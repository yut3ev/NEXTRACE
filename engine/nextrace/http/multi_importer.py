"""Multi-format offline importers for Burp XML, ZAP JSON, Postman, GraphQL, Nmap XML, and CSV/JSONL.

All parsing is strictly offline, size-bounded, XXE-safe (rejecting DOCTYPE/ENTITY),
redacted, and scope-classified via ScopeGuard before persisting to SQLite.
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Dict, List
import xml.etree.ElementTree as ET

from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset, AssetObservation
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AssetRepository

MAX_MULTI_IMPORT_BYTES = 8 * 1024 * 1024  # 8 MiB
_XML_UNSAFE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class MultiImportError(ValueError):
    pass


def _safe_parse_xml(raw_xml: str) -> ET.Element:
    if _XML_UNSAFE_RE.search(raw_xml[:4096]):
        raise MultiImportError("XML DOCTYPE/ENTITY declarations are rejected for XXE safety")
    try:
        return ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise MultiImportError(f"Invalid XML document: {exc}") from exc


class MultiFormatImporter:
    """Normalizes external security tool exports into NEXTRACE assets and observations."""

    SUPPORTED_FORMATS = frozenset({"burp_xml", "zap_json", "postman", "graphql", "nmap_xml", "csv", "jsonl"})

    def __init__(self, asset_repo: AssetRepository) -> None:
        self.asset_repo = asset_repo
        self.redactor = RedactionEngine()

    def import_content(
        self,
        fmt: str,
        raw_content: str,
        program_id: str,
        scope_guard: ScopeGuard,
        filename: str = "import",
    ) -> Dict[str, Any]:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in self.SUPPORTED_FORMATS:
            raise MultiImportError(f"Unsupported format '{fmt}'; supported: {', '.join(sorted(self.SUPPORTED_FORMATS))}")
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise MultiImportError("Import content cannot be empty")
        if len(raw_content.encode("utf-8")) > MAX_MULTI_IMPORT_BYTES:
            raise MultiImportError(f"Import content exceeds {MAX_MULTI_IMPORT_BYTES} bytes limit")

        if clean_fmt == "burp_xml":
            records = self._parse_burp_xml(raw_content)
        elif clean_fmt == "zap_json":
            records = self._parse_zap_json(raw_content)
        elif clean_fmt == "postman":
            records = self._parse_postman(raw_content)
        elif clean_fmt == "graphql":
            records = self._parse_graphql(raw_content)
        elif clean_fmt == "nmap_xml":
            records = self._parse_nmap_xml(raw_content)
        elif clean_fmt == "csv":
            records = self._parse_csv(raw_content)
        else:
            records = self._parse_jsonl(raw_content)

        persisted = 0
        in_scope = 0
        out_of_scope = 0
        unknown = 0
        source_tag = f"{clean_fmt}:{filename[:60]}"

        for rec in records[:2000]:
            target_eval = rec.get("scope_target") or rec["canonical_value"]
            dec = scope_guard.evaluate(target_eval)
            scope_status = dec.status if dec.canonical_host != "invalid" else ScopeStatus.UNKNOWN
            if scope_status == ScopeStatus.IN_SCOPE:
                in_scope += 1
            elif scope_status == ScopeStatus.OUT_OF_SCOPE:
                out_of_scope += 1
            else:
                unknown += 1

            saved = self.asset_repo.upsert(
                Asset(
                    program_id=program_id,
                    asset_type=rec["asset_type"],
                    canonical_value=self.redactor.redact_text(rec["canonical_value"])[:512],
                    display_value=self.redactor.redact_text(rec["display_value"])[:512],
                    scope_status=scope_status,
                    importance=rec.get("importance", 2),
                )
            )
            self.asset_repo.add_observation(
                AssetObservation(
                    asset_id=saved.id,
                    source_type="import",
                    source_name=source_tag,
                    summary_json={"collector_name": f"MultiImporter:{clean_fmt}", **(rec.get("meta") or {})},
                )
            )
            persisted += 1

        return {
            "format": clean_fmt,
            "persisted_assets": persisted,
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "unknown": unknown,
            "network_used": False,
        }

    def _parse_burp_xml(self, raw_xml: str) -> List[Dict[str, Any]]:
        root = _safe_parse_xml(raw_xml)
        records: List[Dict[str, Any]] = []
        for item in root.findall(".//item"):
            url_el = item.find("url")
            method_el = item.find("method")
            status_el = item.find("status")
            url_val = (url_el.text or "").strip() if url_el is not None else ""
            if not url_val:
                continue
            redacted = self.redactor.redact_url(url_val)
            method = (method_el.text or "GET").strip().upper() if method_el is not None else "GET"
            records.append({
                "asset_type": AssetType.URL,
                "canonical_value": redacted,
                "display_value": f"[{method}] {redacted}",
                "scope_target": url_val,
                "meta": {"method": method, "status": (status_el.text or "").strip() if status_el is not None else ""},
            })
        return records

    def _parse_zap_json(self, raw_json: str) -> List[Dict[str, Any]]:
        try:
            doc = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise MultiImportError(f"Invalid ZAP JSON: {exc}") from exc
        records: List[Dict[str, Any]] = []
        sites = doc.get("site", []) if isinstance(doc, dict) else []
        if isinstance(sites, dict):
            sites = [sites]
        for site in sites:
            if not isinstance(site, dict):
                continue
            site_name = str(site.get("@name") or "").strip()
            if site_name:
                records.append({
                    "asset_type": AssetType.URL,
                    "canonical_value": self.redactor.redact_url(site_name),
                    "display_value": self.redactor.redact_url(site_name),
                    "scope_target": site_name,
                    "meta": {"source": "zap_site"},
                })
            for alert in site.get("alerts", []) or []:
                if not isinstance(alert, dict):
                    continue
                for inst in alert.get("instances", []) or []:
                    uri = str(inst.get("uri") or "").strip() if isinstance(inst, dict) else ""
                    if uri:
                        redacted = self.redactor.redact_url(uri)
                        records.append({
                            "asset_type": AssetType.URL,
                            "canonical_value": redacted,
                            "display_value": redacted,
                            "scope_target": uri,
                            "meta": {"alert_name": str(alert.get("name") or "")[:120]},
                        })
        return records

    def _parse_postman(self, raw_json: str) -> List[Dict[str, Any]]:
        try:
            doc = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise MultiImportError(f"Invalid Postman JSON: {exc}") from exc
        records: List[Dict[str, Any]] = []

        def walk_items(items: Any) -> None:
            if not isinstance(items, list):
                return
            for entry in items:
                if not isinstance(entry, dict):
                    continue
                if "item" in entry:
                    walk_items(entry["item"])
                req = entry.get("request")
                if not isinstance(req, dict):
                    continue
                method = str(req.get("method") or "GET").upper()
                url_obj = req.get("url")
                raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj or "")
                raw_url = raw_url.strip()
                if not raw_url:
                    continue
                redacted = self.redactor.redact_url(raw_url)
                records.append({
                    "asset_type": AssetType.ENDPOINT,
                    "canonical_value": f"{method} {redacted}",
                    "display_value": f"[{method}] {redacted}",
                    "scope_target": raw_url,
                    "meta": {"postman_name": str(entry.get("name") or "")[:100]},
                })

        walk_items(doc.get("item", []) if isinstance(doc, dict) else [])
        return records

    def _parse_graphql(self, raw_json: str) -> List[Dict[str, Any]]:
        try:
            doc = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise MultiImportError(f"Invalid GraphQL introspection JSON: {exc}") from exc
        schema = doc.get("data", {}).get("__schema") if isinstance(doc, dict) and isinstance(doc.get("data"), dict) else doc.get("__schema") if isinstance(doc, dict) else None
        if not isinstance(schema, dict):
            raise MultiImportError("Missing __schema object in GraphQL introspection JSON")

        root_names = {
            (schema.get("queryType") or {}).get("name"): "QUERY",
            (schema.get("mutationType") or {}).get("name"): "MUTATION",
            (schema.get("subscriptionType") or {}).get("name"): "SUBSCRIPTION",
        }
        records: List[Dict[str, Any]] = []
        for t in schema.get("types", []) or []:
            if not isinstance(t, dict):
                continue
            op_kind = root_names.get(t.get("name"))
            if not op_kind:
                continue
            for field in t.get("fields", []) or []:
                if not isinstance(field, dict) or not field.get("name"):
                    continue
                fname = str(field["name"])
                records.append({
                    "asset_type": AssetType.ENDPOINT,
                    "canonical_value": f"GRAPHQL {op_kind} {fname}",
                    "display_value": f"[GQL {op_kind}] {fname}",
                    "scope_target": "",
                    "meta": {"graphql_operation": op_kind, "field": fname},
                })
        return records

    def _parse_nmap_xml(self, raw_xml: str) -> List[Dict[str, Any]]:
        root = _safe_parse_xml(raw_xml)
        records: List[Dict[str, Any]] = []
        for host in root.findall(".//host"):
            addr_el = host.find("address")
            ip_val = (addr_el.get("addr") or "").strip() if addr_el is not None else ""
            if not ip_val:
                continue
            records.append({
                "asset_type": AssetType.IP,
                "canonical_value": ip_val,
                "display_value": ip_val,
                "scope_target": ip_val,
                "meta": {"source": "nmap_host"},
            })
            for port in host.findall(".//port"):
                state = port.find("state")
                if state is not None and state.get("state") != "open":
                    continue
                port_id = port.get("portid") or ""
                proto = port.get("protocol") or "tcp"
                svc = port.find("service")
                svc_name = svc.get("name") if svc is not None else "unknown"
                product = svc.get("product") if svc is not None else ""
                version = svc.get("version") if svc is not None else ""
                records.append({
                    "asset_type": AssetType.SERVICE,
                    "canonical_value": f"{ip_val}:{port_id}/{proto}",
                    "display_value": f"{ip_val}:{port_id}/{proto} ({svc_name or 'service'})",
                    "scope_target": ip_val,
                    "meta": {"service": svc_name, "product": product, "version": version},
                })
        return records

    def _parse_csv(self, raw_csv: str) -> List[Dict[str, Any]]:
        reader = csv.DictReader(io.StringIO(raw_csv))
        records: List[Dict[str, Any]] = []
        for row in reader:
            val = str(row.get("url") or row.get("host") or row.get("domain") or row.get("asset") or "").strip()
            if not val:
                continue
            asset_type = AssetType.URL if "://" in val else AssetType.DOMAIN
            redacted = self.redactor.redact_url(val) if asset_type == AssetType.URL else val.lower()
            records.append({
                "asset_type": asset_type,
                "canonical_value": redacted,
                "display_value": redacted,
                "scope_target": val,
                "meta": {"source": "csv_import"},
            })
        return records

    def _parse_jsonl(self, raw_jsonl: str) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for line in raw_jsonl.splitlines():
            clean = line.strip()
            if not clean:
                continue
            try:
                row = json.loads(clean)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            val = str(row.get("url") or row.get("host") or row.get("domain") or row.get("input") or "").strip()
            if not val:
                continue
            asset_type = AssetType.URL if "://" in val else AssetType.SUBDOMAIN
            redacted = self.redactor.redact_url(val) if asset_type == AssetType.URL else val.lower()
            records.append({
                "asset_type": asset_type,
                "canonical_value": redacted,
                "display_value": redacted,
                "scope_target": val,
                "meta": {"source": "jsonl_import"},
            })
        return records
