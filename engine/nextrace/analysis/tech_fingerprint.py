"""Offline Technology Fingerprinting engine (local Wappalyzer/BuiltWith alternative).

Identifies web servers, frameworks, CDNs/WAFs, and frontend libraries from
imported HAR records or raw HTTP/HTML text without any network calls.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset, AssetObservation
from nextrace.storage.repositories import AssetRepository

_TECH_RULES: tuple[Dict[str, Any], ...] = (
    {"name": "Nginx", "category": "Web Server", "header": ("server", re.compile(r"nginx(?:/([\d.]+))?", re.I))},
    {"name": "Apache", "category": "Web Server", "header": ("server", re.compile(r"apache(?:/([\d.]+))?", re.I))},
    {"name": "Cloudflare", "category": "CDN/WAF", "header": ("cf-ray", re.compile(r".+"))},
    {"name": "Cloudflare", "category": "CDN/WAF", "header": ("server", re.compile(r"cloudflare", re.I))},
    {"name": "Amazon CloudFront", "category": "CDN/WAF", "header": ("x-amz-cf-id", re.compile(r".+"))},
    {"name": "Express", "category": "Web Framework", "header": ("x-powered-by", re.compile(r"express(?:/([\d.]+))?", re.I))},
    {"name": "PHP", "category": "Runtime", "header": ("x-powered-by", re.compile(r"php(?:/([\d.]+))?", re.I))},
    {"name": "ASP.NET", "category": "Web Framework", "header": ("x-aspnet-version", re.compile(r"([\d.]+)"))},
    {"name": "Next.js", "category": "Frontend Framework", "header": ("x-powered-by", re.compile(r"next\.js(?:\s+([\d.]+))?", re.I))},
    {"name": "Next.js", "category": "Frontend Framework", "body": re.compile(r"__NEXT_DATA__|/_next/static/")},
    {"name": "React", "category": "Frontend Library", "body": re.compile(r"react(?:-dom)?(?:\.production\.min\.js|@([\d.]+))|data-reactroot", re.I)},
    {"name": "Vue.js", "category": "Frontend Framework", "body": re.compile(r"vue(?:\.runtime)?(?:\.min)?\.js|__VUE__|data-v-[a-f0-9]{6}", re.I)},
    {"name": "Angular", "category": "Frontend Framework", "body": re.compile(r"ng-version=\"([\d.]+)\"|angular(?:\.min)?\.js", re.I)},
    {"name": "jQuery", "category": "Frontend Library", "body": re.compile(r"jquery[-.]([\d.]+)(?:\.min)?\.js", re.I)},
    {"name": "Django", "category": "Web Framework", "cookie": re.compile(r"\bcsrftoken\b|\bdjango", re.I)},
    {"name": "Laravel", "category": "Web Framework", "cookie": re.compile(r"\blaravel_session\b|\bXSRF-TOKEN\b")},
    {"name": "Spring Boot", "category": "Web Framework", "cookie": re.compile(r"\bJSESSIONID\b")},
    {"name": "WordPress", "category": "CMS", "body": re.compile(r"/wp-content/|/wp-includes/|content=\"WordPress\s*([\d.]+)?\"", re.I)},
    {"name": "GraphQL", "category": "API", "body": re.compile(r"\"__schema\"|\"__typename\"|/graphql", re.I)},
)


def fingerprint_from_har(
    har_content: str,
    program_id: Optional[str] = None,
    asset_repo: Optional[AssetRepository] = None,
    persist: bool = True,
) -> Dict[str, Any]:
    try:
        doc = json.loads(har_content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON: {exc}") from exc

    entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR 1.2 document: missing log.entries")

    detected: Dict[str, Dict[str, Any]] = {}

    def record(name: str, category: str, version: Optional[str], evidence_signal: str) -> None:
        key = name.lower()
        existing = detected.get(key)
        if existing is None:
            detected[key] = {
                "name": name,
                "category": category,
                "version": version or "",
                "signals": [evidence_signal],
            }
        else:
            if version and not existing["version"]:
                existing["version"] = version
            if evidence_signal not in existing["signals"] and len(existing["signals"]) < 10:
                existing["signals"].append(evidence_signal)

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        resp = entry.get("response", {}) or {}
        headers_map: Dict[str, List[str]] = {}
        for h in resp.get("headers", []) or []:
            if isinstance(h, dict):
                k = str(h.get("name") or "").strip().lower()
                v = str(h.get("value") or "").strip()
                if k:
                    headers_map.setdefault(k, []).append(v)
        cookies_blob = " ".join(headers_map.get("set-cookie", []))
        body_text = str((resp.get("content") or {}).get("text") or "")[:120_000]

        for rule in _TECH_RULES:
            if "header" in rule:
                hdr_name, pattern = rule["header"]
                for val in headers_map.get(hdr_name, []):
                    m = pattern.search(val)
                    if m:
                        ver = m.group(1) if m.lastindex else None
                        record(rule["name"], rule["category"], ver, f"header:{hdr_name}")
            if "cookie" in rule and cookies_blob:
                if rule["cookie"].search(cookies_blob):
                    record(rule["name"], rule["category"], None, "cookie")
            if "body" in rule and body_text:
                m = rule["body"].search(body_text)
                if m:
                    ver = m.group(1) if m.lastindex else None
                    record(rule["name"], rule["category"], ver, "response_body")

    results = sorted(detected.values(), key=lambda x: (x["category"], x["name"]))
    persisted = 0
    if persist and program_id and asset_repo is not None:
        for tech in results:
            label = f"{tech['name']}@{tech['version']}" if tech["version"] else tech["name"]
            saved = asset_repo.upsert(
                Asset(
                    program_id=program_id,
                    asset_type=AssetType.TECHNOLOGY,
                    canonical_value=label.lower(),
                    display_value=label,
                    scope_status=ScopeStatus.IN_SCOPE,
                    importance=2,
                )
            )
            asset_repo.add_observation(
                AssetObservation(
                    asset_id=saved.id,
                    source_type="import",
                    source_name="tech_fingerprint",
                    summary_json={"collector_name": "TechFingerprinter", "category": tech["category"], "signals": tech["signals"]},
                )
            )
            persisted += 1

    return {
        "technologies": results,
        "count": len(results),
        "persisted_assets": persisted,
        "network_used": False,
    }
