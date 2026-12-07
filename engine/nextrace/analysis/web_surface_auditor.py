"""Passive Web Attack-Surface Auditor (SSRF, Open Redirect, Cache Poisoning, Host Header & Desync).

Inspects recorded HAR traffic or live HTTP response metadata to identify
high-impact web vulnerability surfaces without issuing destructive probes:
  - SSRF parameter / webhook URL sinks (CWE-918)
  - Open Redirect parameters & external 3xx Location reflections (CWE-601)
  - Web Cache Poisoning / Web Cache Deception indicators (CWE-525)
  - Host-header / Password-reset poisoning surface (CWE-640)
  - HTTP Request Smuggling / Desync proxy-chain & header ambiguity indicators (CWE-444)
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_SSRF_PARAM_NAMES = {
    "url",
    "uri",
    "target",
    "dest",
    "destination",
    "webhook",
    "callback",
    "callback_url",
    "webhook_url",
    "proxy",
    "fetch",
    "feed",
    "endpoint",
    "image_url",
    "avatar_url",
    "pdf_url",
    "import_url",
    "source_url",
}
_REDIRECT_PARAM_NAMES = {
    "next",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_to",
    "returnurl",
    "continue",
    "goto",
    "out",
    "view",
    "r",
}
_INTERNAL_TARGET_RE = re.compile(
    r"(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|file://|gopher://|dict://)",
    re.IGNORECASE,
)
_URL_VALUE_RE = re.compile(r"^(?:https?://|//|file://|ftp://)", re.IGNORECASE)
_CACHE_HIT_RE = re.compile(r"\b(?:hit|stale|revalidated)\b", re.IGNORECASE)
_RESET_PATH_RE = re.compile(r"/(?:forgot|reset|recover|invite|verify|password)", re.IGNORECASE)


def _headers_map(headers: List[Dict[str, Any]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in headers or []:
        name = str(item.get("name", "")).lower().strip()
        if name:
            out[name] = str(item.get("value", ""))
    return out


def audit_http_cache_and_headers(
    url: str,
    req_headers: Dict[str, str],
    resp_headers: Dict[str, str],
    status: int,
) -> List[Dict[str, Any]]:
    """Audits a single HTTP exchange's headers for cache poisoning, cache deception, and desync signals."""
    hits: List[Dict[str, Any]] = []
    req_l = {k.lower(): v for k, v in req_headers.items()}
    resp_l = {k.lower(): v for k, v in resp_headers.items()}

    cache_control = resp_l.get("cache-control", "").lower()
    x_cache = resp_l.get("x-cache", "") + " " + resp_l.get("cf-cache-status", "") + " " + resp_l.get("x-cache-status", "")
    is_cached = bool(_CACHE_HIT_RE.search(x_cache)) or ("public" in cache_control and "no-store" not in cache_control)

    # 1. Web Cache Deception: authenticated response cached publicly
    has_auth_context = "authorization" in req_l or "cookie" in req_l or "set-cookie" in resp_l
    if is_cached and has_auth_context and "private" not in cache_control and "no-store" not in cache_control:
        hits.append({
            "rule_id": "web-cache-deception-surface",
            "title": f"Authenticated Response Cached Without private/no-store on {urlsplit(url).path or '/'}",
            "category": "cache_poisoning",
            "severity": Severity.HIGH,
            "cwe": "CWE-525",
            "url": url,
            "impact": "Shared CDN/proxy caches may store authenticated user responses or Set-Cookie headers; enforce Cache-Control: private, no-store.",
        })

    # 2. Unkeyed Forwarding Headers + Cacheable Response
    unkeyed = [h for h in ("x-forwarded-host", "x-host", "x-original-url", "x-rewrite-url", "x-forwarded-scheme") if h in req_l]
    vary = resp_l.get("vary", "").lower()
    missing_from_vary = [h for h in unkeyed if h not in vary]
    if is_cached and missing_from_vary:
        hits.append({
            "rule_id": "web-cache-poisoning-unkeyed-header",
            "title": f"Cacheable Response With Unkeyed Header(s) ({', '.join(missing_from_vary)})",
            "category": "cache_poisoning",
            "severity": Severity.HIGH,
            "cwe": "CWE-444",
            "url": url,
            "impact": "Unkeyed forwarding headers on cached responses can poison cached links, redirects, or scripts for other users.",
        })

    # 3. Password Reset / Invite Host-Header Poisoning Surface
    if _RESET_PATH_RE.search(urlsplit(url).path or "") and any(h in req_l for h in ("x-forwarded-host", "x-host", "forwarded")):
        hits.append({
            "rule_id": "host-header-reset-surface",
            "title": f"Password-Reset / Invite Endpoint Accepts Forwarding Host Header ({urlsplit(url).path})",
            "category": "host_header_injection",
            "severity": Severity.HIGH,
            "cwe": "CWE-640",
            "url": url,
            "impact": "If the application builds password-reset or invite URLs from X-Forwarded-Host, attackers can hijack reset tokens.",
        })

    # 4. Ambiguous CL + TE Desync Indicator
    if "transfer-encoding" in resp_l and "content-length" in resp_l:
        hits.append({
            "rule_id": "http-desync-cl-te-ambiguity",
            "title": f"Ambiguous Content-Length + Transfer-Encoding Headers on {urlsplit(url).path or '/'}",
            "category": "http_desync",
            "severity": Severity.HIGH,
            "cwe": "CWE-444",
            "url": url,
            "impact": "Simultaneous Content-Length and Transfer-Encoding headers violate RFC 9112 and indicate HTTP Request/Response Smuggling risk.",
        })

    return hits


def audit_har_web_surface(
    har_data: Dict[str, Any],
    *,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    persist_findings: bool = False,
) -> Dict[str, Any]:
    """Passively audits HAR traffic for SSRF, Open Redirect, Cache Poisoning, Host-Header, and Desync surfaces."""
    redactor = RedactionEngine()
    entries = har_data.get("log", {}).get("entries", []) if isinstance(har_data, dict) else []
    hits: List[Dict[str, Any]] = []
    seen: set[str] = set()

    def add_hit(item: Dict[str, Any]) -> None:
        key = f"{item['rule_id']}|{urlsplit(item['url']).netloc}{urlsplit(item['url']).path}"
        if key not in seen:
            seen.add(key)
            hits.append(item)

    for entry in entries:
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = str(req.get("url", ""))
        if not url:
            continue

        parsed = urlsplit(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        req_headers = _headers_map(req.get("headers", []))
        resp_headers = _headers_map(resp.get("headers", []))
        status = int(resp.get("status", 0) or 0)

        # Inspect query parameters & JSON body fields for SSRF / Open Redirect sinks
        body_params: Dict[str, List[str]] = {}
        post_text = str(req.get("postData", {}).get("text", "") or "")
        if post_text.strip().startswith("{"):
            try:
                body_obj = json.loads(post_text)
                if isinstance(body_obj, dict):
                    for k, v in body_obj.items():
                        if isinstance(v, str):
                            body_params[k.lower()] = [v]
            except json.JSONDecodeError:
                pass

        all_params: Dict[str, List[str]] = {k.lower(): vals for k, vals in qs.items()}
        for k, vals in body_params.items():
            all_params.setdefault(k, []).extend(vals)

        for param, vals in all_params.items():
            for val in vals:
                if param in _SSRF_PARAM_NAMES and _URL_VALUE_RE.match(val.strip()):
                    is_internal = bool(_INTERNAL_TARGET_RE.search(val))
                    add_hit({
                        "rule_id": "ssrf-internal-sink" if is_internal else "ssrf-url-parameter-sink",
                        "title": (
                            f"Critical SSRF Sink Targeting Internal/Metadata Address via '{param}' on {parsed.path or '/'}"
                            if is_internal
                            else f"Potential SSRF URL Parameter Sink ('{param}') on {parsed.path or '/'}"
                        ),
                        "category": "ssrf_surface",
                        "severity": Severity.CRITICAL if is_internal else Severity.HIGH,
                        "cwe": "CWE-918",
                        "url": url,
                        "impact": "Server-side URL fetching parameters must enforce strict allowlists, DNS pinning, and block loopback/RFC1918/metadata IPs.",
                    })

                if param in _REDIRECT_PARAM_NAMES and _URL_VALUE_RE.match(val.strip()):
                    target_host = urlsplit(val.strip()).netloc.lower()
                    loc = resp_headers.get("location", "")
                    reflected_in_3xx = 300 <= status < 400 and (target_host and target_host in loc.lower())
                    if reflected_in_3xx or (target_host and target_host != parsed.netloc.lower()):
                        add_hit({
                            "rule_id": "open-redirect-surface",
                            "title": f"Open Redirect Surface via '{param}' on {parsed.path or '/'}",
                            "category": "open_redirect",
                            "severity": Severity.HIGH if reflected_in_3xx else Severity.MEDIUM,
                            "cwe": "CWE-601",
                            "url": url,
                            "impact": "Unvalidated external redirect parameters enable phishing and OAuth token/code theft; restrict redirects to relative paths or an allowlist.",
                        })

        for header_hit in audit_http_cache_and_headers(url, req_headers, resp_headers, status):
            add_hit(header_hit)

    persisted_ids: List[str] = []
    if persist_findings and program_id and finding_repo and evidence_repo:
        for hit in hits[:40]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.HTTP_EXCHANGE,
                title=f"Web Surface Audit: {hit['rule_id']}",
                raw_content=f"Rule: {hit['rule_id']} ({hit['cwe']})\nURL: {redactor.redact_text(hit['url'])}\nImpact: {hit['impact']}",
                source_ref="web_surface_auditor",
            )
            f = finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=redactor.redact_text(hit["title"])[:280],
                    category=hit["category"],
                    severity=hit["severity"],
                    confidence=Confidence.HIGH if hit["severity"] == Severity.CRITICAL else Confidence.MEDIUM,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=f"[{hit['cwe']}] {hit['impact']}",
                    evidence_ids=[ev.id],
                )
            )
            persisted_ids.append(f.id)

    return {
        "entries_analyzed": len(entries),
        "finding_count": len(hits),
        "persisted_finding_ids": persisted_ids,
        "findings": [
            {
                "rule_id": h["rule_id"],
                "title": h["title"],
                "category": h["category"],
                "severity": h["severity"].value,
                "cwe": h["cwe"],
                "url": redactor.redact_text(h["url"]),
                "impact": h["impact"],
            }
            for h in hits
        ],
    }
