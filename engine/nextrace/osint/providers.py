"""Scope-gated passive OSINT aggregator with free and BYOK providers.

All providers query official passive index APIs only (never contacting the
target directly and never submitting target URLs to third-party scanners).
Every parsed hostname, URL, or IP is validated by ScopeGuard before storage.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import logging
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import quote, urlsplit

import httpx

from nextrace.domain.enums import AssetType
from nextrace.domain.models import Asset, AssetObservation
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.security.secrets import SecretStore
from nextrace.storage.repositories import AssetRepository

logger = logging.getLogger("nextrace.osint.providers")

MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB per provider response
MAX_RECORDS_PER_PROVIDER = 500


@dataclass(frozen=True)
class OSINTProviderSpec:
    id: str
    title: str
    requires_key: bool
    key_service: str
    key_name: str
    description: str
    docs_url: str
    passive_only: bool = True


OSINT_PROVIDER_CATALOG: tuple[OSINTProviderSpec, ...] = (
    OSINTProviderSpec(
        id="crtsh",
        title="crt.sh (Certificate Transparency)",
        requires_key=False,
        key_service="osint",
        key_name="crtsh_api_key",
        description="Queries Certificate Transparency logs for subdomains of an in-scope domain.",
        docs_url="https://crt.sh/",
    ),
    OSINTProviderSpec(
        id="wayback",
        title="Wayback Machine (CDX Archive)",
        requires_key=False,
        key_service="osint",
        key_name="wayback_api_key",
        description="Retrieves historical archived URLs from Internet Archive CDX without contacting the target.",
        docs_url="https://archive.org/developers/wayback-cdx-server.html",
    ),
    OSINTProviderSpec(
        id="otx",
        title="AlienVault OTX",
        requires_key=False,
        key_service="osint",
        key_name="otx_api_key",
        description="Passive DNS and historical URL intelligence from OTX (optional API key improves quota).",
        docs_url="https://otx.alienvault.com/api",
    ),
    OSINTProviderSpec(
        id="hackertarget",
        title="HackerTarget Hostsearch",
        requires_key=False,
        key_service="osint",
        key_name="hackertarget_api_key",
        description="Passive host/IP records from HackerTarget (optional API key increases daily quota).",
        docs_url="https://hackertarget.com/ip-tools/",
    ),
    OSINTProviderSpec(
        id="shodan",
        title="Shodan (BYOK)",
        requires_key=True,
        key_service="osint",
        key_name="shodan_api_key",
        description="Passive DNS and internet-wide service index via Shodan API.",
        docs_url="https://developer.shodan.io/api",
    ),
    OSINTProviderSpec(
        id="censys",
        title="Censys Search (BYOK)",
        requires_key=True,
        key_service="osint",
        key_name="censys_api_key",
        description="Passive certificate and host intelligence via Censys API token.",
        docs_url="https://search.censys.io/api",
    ),
    OSINTProviderSpec(
        id="securitytrails",
        title="SecurityTrails (BYOK)",
        requires_key=True,
        key_service="osint",
        key_name="securitytrails_api_key",
        description="Passive subdomain enumeration from SecurityTrails DNS index.",
        docs_url="https://docs.securitytrails.com/",
    ),
    OSINTProviderSpec(
        id="urlscan",
        title="URLScan.io Search-Only (BYOK)",
        requires_key=True,
        key_service="osint",
        key_name="urlscan_api_key",
        description="Read-only search of existing URLScan records; never submits or scans target URLs.",
        docs_url="https://urlscan.io/docs/api/",
    ),
    OSINTProviderSpec(
        id="virustotal",
        title="VirusTotal Subdomains (BYOK)",
        requires_key=True,
        key_service="osint",
        key_name="virustotal_api_key",
        description="Passive subdomain relationships from VirusTotal v3 API.",
        docs_url="https://docs.virustotal.com/reference/overview",
    ),
)

PROVIDER_BY_ID: Dict[str, OSINTProviderSpec] = {spec.id: spec for spec in OSINT_PROVIDER_CATALOG}


def _default_http_get(url: str, headers: Dict[str, str], timeout: float = 12.0) -> tuple[int, str]:
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        response = client.get(url, headers=headers)
        raw = response.content[:MAX_PROVIDER_RESPONSE_BYTES]
        return response.status_code, raw.decode("utf-8", errors="replace")


def _clean_hostname(raw: str) -> Optional[str]:
    value = raw.strip().lower().lstrip("*.").rstrip(".")
    if not value or len(value) > 253 or " " in value or "/" in value or "@" in value:
        return None
    if not all(ch.isalnum() or ch in ".-" for ch in value):
        return None
    if "." not in value:
        return None
    return value


def _classify_asset_type(value: str) -> AssetType:
    if "://" in value:
        return AssetType.URL
    try:
        ipaddress.ip_address(value)
        return AssetType.IP
    except ValueError:
        return AssetType.SUBDOMAIN


class OSINTAggregator:
    """Executes passive OSINT queries and persists strictly in-scope results."""

    def __init__(
        self,
        asset_repo: AssetRepository,
        secret_store: Optional[SecretStore] = None,
        http_get: Optional[Callable[[str, Dict[str, str], float], tuple[int, str]]] = None,
    ) -> None:
        self.asset_repo = asset_repo
        self.secret_store = secret_store
        self.http_get = http_get or _default_http_get
        self.redactor = RedactionEngine()

    def list_providers(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for spec in OSINT_PROVIDER_CATALOG:
            has_key = bool(
                self.secret_store and self.secret_store.get_secret(spec.key_service, spec.key_name)
            )
            rows.append({
                "id": spec.id,
                "title": spec.title,
                "requires_key": spec.requires_key,
                "key_configured": has_key,
                "ready": (not spec.requires_key) or has_key,
                "passive_only": spec.passive_only,
                "description": spec.description,
                "docs_url": spec.docs_url,
            })
        return rows

    def configure_key(self, provider_id: str, api_key: Optional[str] = None, clear: bool = False) -> Dict[str, Any]:
        spec = PROVIDER_BY_ID.get(provider_id)
        if spec is None:
            raise ValueError(f"Unknown OSINT provider '{provider_id}'")
        if self.secret_store is None:
            raise RuntimeError("SecretStore is not configured")
        if clear:
            self.secret_store.delete_secret(spec.key_service, spec.key_name)
        else:
            if not isinstance(api_key, str) or not api_key.strip() or len(api_key.strip()) > 512:
                raise ValueError("api_key must be a non-empty string")
            self.secret_store.store_secret(spec.key_service, spec.key_name, api_key.strip())
        return next(item for item in self.list_providers() if item["id"] == provider_id)

    def _get_key(self, spec: OSINTProviderSpec) -> Optional[str]:
        if self.secret_store is None:
            return None
        return self.secret_store.get_secret(spec.key_service, spec.key_name)

    def _query_provider(self, spec: OSINTProviderSpec, domain: str) -> List[Dict[str, Any]]:
        key = self._get_key(spec)
        if spec.requires_key and not key:
            raise PermissionError(f"Provider '{spec.id}' requires a configured BYOK API key")

        enc_domain = quote(domain, safe="")
        headers: Dict[str, str] = {"User-Agent": "NEXTRACE-Passive-OSINT/0.1.1", "Accept": "application/json"}

        if spec.id == "crtsh":
            url = f"https://crt.sh/?q=%25.{enc_domain}&output=json"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"crt.sh returned HTTP {status}")
            return self._parse_crtsh(body)

        if spec.id == "wayback":
            url = (
                f"https://web.archive.org/cdx/search/cdx?url=*.{enc_domain}/*"
                "&output=json&fl=original,statuscode,timestamp&collapse=urlkey&limit=200"
            )
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"Wayback CDX returned HTTP {status}")
            return self._parse_wayback(body)

        if spec.id == "otx":
            if key:
                headers["X-OTX-API-KEY"] = key
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{enc_domain}/passive_dns"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"AlienVault OTX returned HTTP {status}")
            return self._parse_otx(body)

        if spec.id == "hackertarget":
            url = f"https://api.hackertarget.com/hostsearch/?q={enc_domain}"
            if key:
                url += f"&apikey={quote(key, safe='')}"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"HackerTarget returned HTTP {status}")
            return self._parse_hackertarget(body)

        if spec.id == "shodan":
            url = f"https://api.shodan.io/dns/domain/{enc_domain}?key={quote(key or '', safe='')}"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"Shodan returned HTTP {status}")
            return self._parse_shodan(body, domain)

        if spec.id == "censys":
            headers["Authorization"] = f"Bearer {key}"
            url = f"https://search.censys.io/api/v2/hosts/search?q={quote(domain, safe='')}&per_page=50"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"Censys returned HTTP {status}")
            return self._parse_censys(body)

        if spec.id == "securitytrails":
            headers["APIKEY"] = key or ""
            url = f"https://api.securitytrails.com/v1/domain/{enc_domain}/subdomains?children_only=false"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"SecurityTrails returned HTTP {status}")
            return self._parse_securitytrails(body, domain)

        if spec.id == "urlscan":
            headers["API-Key"] = key or ""
            # Search-only endpoint; NEVER submits target URLs.
            url = f"https://urlscan.io/api/v1/search/?q=domain:{enc_domain}&size=100"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"URLScan search returned HTTP {status}")
            return self._parse_urlscan(body)

        if spec.id == "virustotal":
            headers["x-apikey"] = key or ""
            url = f"https://www.virustotal.com/api/v3/domains/{enc_domain}/subdomains?limit=40"
            status, body = self.http_get(url, headers, 12.0)
            if status != 200:
                raise RuntimeError(f"VirusTotal returned HTTP {status}")
            return self._parse_virustotal(body)

        raise ValueError(f"Unsupported provider '{spec.id}'")

    def _parse_crtsh(self, body: str) -> List[Dict[str, Any]]:
        rows = json.loads(body)
        if not isinstance(rows, list):
            return []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for entry in rows:
            if not isinstance(entry, dict):
                continue
            name_value = str(entry.get("name_value") or "")
            for line in name_value.splitlines():
                host = _clean_hostname(line)
                if host and host not in seen:
                    seen.add(host)
                    found.append({"value": host, "meta": {"issuer": str(entry.get("issuer_name") or "")[:120]}})
                    if len(found) >= MAX_RECORDS_PER_PROVIDER:
                        return found
        return found

    def _parse_wayback(self, body: str) -> List[Dict[str, Any]]:
        rows = json.loads(body)
        if not isinstance(rows, list) or len(rows) <= 1:
            return []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for row in rows[1:]:
            if not isinstance(row, list) or not row:
                continue
            raw_url = str(row[0]).strip()
            parsed = urlsplit(raw_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                continue
            redacted = self.redactor.redact_url(raw_url)
            if redacted not in seen:
                seen.add(redacted)
                found.append({
                    "value": redacted,
                    "meta": {"archive_status": str(row[1]) if len(row) > 1 else "", "timestamp": str(row[2]) if len(row) > 2 else ""},
                })
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_otx(self, body: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        records = data.get("passive_dns", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for item in records:
            if not isinstance(item, dict):
                continue
            host = _clean_hostname(str(item.get("hostname") or ""))
            if host and host not in seen:
                seen.add(host)
                found.append({"value": host, "meta": {"record_type": str(item.get("record_type") or "")}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_hackertarget(self, body: str) -> List[Dict[str, Any]]:
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for line in body.splitlines():
            if "," not in line:
                continue
            host_raw, ip_raw = line.split(",", 1)
            host = _clean_hostname(host_raw)
            if host and host not in seen:
                seen.add(host)
                found.append({"value": host, "meta": {"resolved_ip": ip_raw.strip()[:64]}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_shodan(self, body: str, domain: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        subs = data.get("subdomains", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for sub in subs:
            host = _clean_hostname(f"{sub}.{domain}")
            if host and host not in seen:
                seen.add(host)
                found.append({"value": host, "meta": {"provider": "shodan"}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_censys(self, body: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        hits = data.get("result", {}).get("hits", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            ip_val = str(hit.get("ip") or "").strip()
            if ip_val and ip_val not in seen:
                seen.add(ip_val)
                found.append({"value": ip_val, "meta": {"provider": "censys"}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_securitytrails(self, body: str, domain: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        subs = data.get("subdomains", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for sub in subs:
            host = _clean_hostname(f"{sub}.{domain}")
            if host and host not in seen:
                seen.add(host)
                found.append({"value": host, "meta": {"provider": "securitytrails"}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_urlscan(self, body: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        results = data.get("results", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for item in results:
            page = item.get("page", {}) if isinstance(item, dict) else {}
            raw_url = str(page.get("url") or "").strip()
            if not raw_url:
                continue
            parsed = urlsplit(raw_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                continue
            redacted = self.redactor.redact_url(raw_url)
            if redacted not in seen:
                seen.add(redacted)
                found.append({"value": redacted, "meta": {"status": page.get("status"), "server": page.get("server")}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def _parse_virustotal(self, body: str) -> List[Dict[str, Any]]:
        data = json.loads(body)
        items = data.get("data", []) if isinstance(data, dict) else []
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            host = _clean_hostname(str(item.get("id") or ""))
            if host and host not in seen:
                seen.add(host)
                found.append({"value": host, "meta": {"provider": "virustotal"}})
                if len(found) >= MAX_RECORDS_PER_PROVIDER:
                    return found
        return found

    def query(
        self,
        program_id: str,
        domain: str,
        scope_guard: ScopeGuard,
        provider_ids: Sequence[str],
        persist: bool = True,
    ) -> Dict[str, Any]:
        decision = scope_guard.evaluate(domain)
        if not decision.is_in_scope or decision.canonical_host != domain.strip().lower():
            raise ValueError("Target domain must be a canonical hostname explicitly within program scope")

        canonical_domain = decision.canonical_host
        selected = [pid.strip().lower() for pid in provider_ids if isinstance(pid, str) and pid.strip()]
        if not selected:
            raise ValueError("At least one OSINT provider must be selected")

        provider_reports: List[Dict[str, Any]] = []
        persisted_count = 0
        rejected_out_of_scope = 0
        collected_items: List[Dict[str, Any]] = []

        for pid in selected:
            spec = PROVIDER_BY_ID.get(pid)
            if spec is None:
                provider_reports.append({"provider": pid, "status": "error", "error": "Unknown provider", "in_scope": 0, "rejected": 0})
                continue
            try:
                raw_items = self._query_provider(spec, canonical_domain)
            except Exception as exc:
                provider_reports.append({
                    "provider": pid,
                    "status": "error",
                    "error": self.redactor.redact_text(str(exc)),
                    "in_scope": 0,
                    "rejected": 0,
                })
                continue

            in_scope_local = 0
            rejected_local = 0
            for entry in raw_items:
                val = entry["value"]
                item_dec = scope_guard.evaluate(val)
                if not item_dec.is_in_scope:
                    rejected_local += 1
                    rejected_out_of_scope += 1
                    continue
                in_scope_local += 1
                asset_type = _classify_asset_type(val)
                if persist:
                    saved = self.asset_repo.upsert(
                        Asset(
                            program_id=program_id,
                            asset_type=asset_type,
                            canonical_value=val,
                            display_value=val,
                            scope_status=item_dec.status,
                        )
                    )
                    self.asset_repo.add_observation(
                        AssetObservation(
                            asset_id=saved.id,
                            source_type="osint",
                            source_name=spec.id,
                            confidence=0.8,
                            summary_json={
                                "collector_name": "OSINTAggregator",
                                "provider_title": spec.title,
                                **(entry.get("meta") or {}),
                            },
                        )
                    )
                    persisted_count += 1
                collected_items.append({
                    "provider": spec.id,
                    "asset_type": asset_type.value,
                    "value": val,
                    "scope_status": item_dec.status.value,
                })

            provider_reports.append({
                "provider": pid,
                "status": "ok",
                "in_scope": in_scope_local,
                "rejected": rejected_local,
            })

        return {
            "domain": canonical_domain,
            "persisted_count": persisted_count,
            "rejected_out_of_scope": rejected_out_of_scope,
            "providers": provider_reports,
            "results": collected_items[:500],
            "notice": "Passive OSINT index results only; no direct requests were sent to target hosts.",
        }
