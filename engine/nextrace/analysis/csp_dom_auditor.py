"""Deep Content-Security-Policy (CSP) Weakness & Bypass Surface Analyzer.

Parses CSP directives locally to detect real XSS/clickjacking bypass patterns
even when a CSP header is present:
  - 'unsafe-inline' or 'unsafe-eval' in script-src / default-src (High)
  - Wildcard '*' or 'data:' / 'blob:' / 'http:' in script-src (High)
  - Known public CDN/JSONP script hosts without strict-dynamic/nonce (Medium)
  - Missing object-src 'none' or base-uri (Medium)
  - Missing frame-ancestors clickjacking protection (Medium)
"""
from __future__ import annotations

from typing import Any, Dict, List

_JSONP_BYPASS_CDNS: tuple[str, ...] = (
    "googleapis.com",
    "ajax.googleapis.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "googletagmanager.com",
    "google-analytics.com",
)


def parse_csp(csp_header: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for raw_part in (csp_header or "").split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def audit_csp_policy(csp_header: str) -> Dict[str, Any]:
    directives = parse_csp(csp_header)
    issues: List[Dict[str, str]] = []

    if not directives:
        return {
            "directives_count": 0,
            "issue_count": 1,
            "issues": [{
                "kind": "csp_empty",
                "severity": "medium",
                "title": "Empty or unparseable Content-Security-Policy header",
                "detail": "No effective CSP directives were found.",
            }],
        }

    effective_script = directives.get("script-src") or directives.get("default-src") or []
    lower_script = [t.lower() for t in effective_script]
    has_nonce_or_strict = any(t.startswith("'nonce-") or t == "'strict-dynamic'" for t in lower_script)

    if "'unsafe-inline'" in lower_script and not has_nonce_or_strict:
        issues.append({
            "kind": "csp_unsafe_inline",
            "severity": "high",
            "title": "CSP allows 'unsafe-inline' in script execution",
            "detail": "Inline script execution weakens XSS mitigation unless overridden by nonce/strict-dynamic.",
        })

    if "'unsafe-eval'" in lower_script:
        issues.append({
            "kind": "csp_unsafe_eval",
            "severity": "high",
            "title": "CSP allows 'unsafe-eval' in script execution",
            "detail": "Permitting eval()/Function() enables DOM XSS gadget execution.",
        })

    if any(t in {"*", "https:", "http:", "data:", "blob:"} for t in lower_script):
        issues.append({
            "kind": "csp_wildcard_script_src",
            "severity": "high",
            "title": "CSP script-src permits wildcard or overly broad scheme (* / data: / https:)",
            "detail": f"Broad script-src tokens found: {', '.join(t for t in lower_script if t in {'*', 'https:', 'http:', 'data:', 'blob:'})}.",
        })

    if not has_nonce_or_strict:
        matched_cdns = [cdn for cdn in _JSONP_BYPASS_CDNS if any(cdn in t for t in lower_script)]
        if matched_cdns:
            issues.append({
                "kind": "csp_jsonp_cdn_bypass_surface",
                "severity": "medium",
                "title": f"CSP script-src trusts public CDN/JSONP host(s) ({', '.join(matched_cdns[:3])})",
                "detail": "Allowlisting broad public CDNs without nonces/hashes may permit CSP bypass via hosted libraries or JSONP endpoints.",
            })

    obj_src = [t.lower() for t in (directives.get("object-src") or directives.get("default-src") or [])]
    if "'none'" not in obj_src:
        issues.append({
            "kind": "csp_missing_object_src_none",
            "severity": "medium",
            "title": "CSP omits object-src 'none'",
            "detail": "Set object-src 'none' to block plugin/object-based script execution.",
        })

    if "base-uri" not in directives:
        issues.append({
            "kind": "csp_missing_base_uri",
            "severity": "low",
            "title": "CSP omits base-uri directive",
            "detail": "Missing base-uri can allow <base> tag injection to hijack relative script URLs.",
        })

    if "frame-ancestors" not in directives:
        issues.append({
            "kind": "csp_missing_frame_ancestors",
            "severity": "low",
            "title": "CSP omits frame-ancestors clickjacking protection",
            "detail": "Add frame-ancestors 'none' or 'self' to defend against UI redressing / clickjacking.",
        })

    return {
        "directives_count": len(directives),
        "issue_count": len(issues),
        "issues": issues,
    }
