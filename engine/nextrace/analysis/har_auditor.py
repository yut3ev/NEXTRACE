"""Passive HTTP Security Auditor for offline HAR 1.2 traffic.

Inspects security headers, Set-Cookie flags, permissive CORS configurations,
and response error/stack-trace leakage strictly from imported HAR data without
replaying any requests.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

MAX_HAR_AUDIT_BYTES = 8 * 1024 * 1024

_ERROR_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("sql_error", re.compile(r"\b(?:SQLSTATE\[|ORA-\d{4,5}|PostgreSQL.*ERROR|MySQL.*syntax|sqlite3\.OperationalError)", re.IGNORECASE)),
    ("java_stacktrace", re.compile(r"\b(?:java\.lang\.\w+Exception|at\s+[a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\))")),
    ("dotnet_stacktrace", re.compile(r"System\.\w+Exception:|\bServer Error in '/' Application\b")),
    ("php_error", re.compile(r"\b(?:Fatal error|Parse error|Warning):\s+.+\s+in\s+/.+\.php\s+on\s+line\s+\d+")),
)


def audit_har_passive(
    har_content: str,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    if not isinstance(har_content, str) or not har_content.strip():
        raise ValueError("HAR content is required")
    if len(har_content.encode("utf-8")) > MAX_HAR_AUDIT_BYTES:
        raise ValueError("HAR content exceeds 8 MiB passive audit limit")

    try:
        doc = json.loads(har_content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON: {exc}") from exc

    entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR 1.2 document: missing log.entries")

    redactor = RedactionEngine()
    issues: List[Dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def add_issue(kind: str, severity: str, title: str, url: str, detail: str) -> None:
        redacted_url = redactor.redact_url(url)
        key = (kind, redacted_url)
        if key in seen_keys or len(issues) >= 150:
            return
        seen_keys.add(key)
        issues.append({
            "kind": kind,
            "severity": severity,
            "title": title,
            "url": redacted_url,
            "detail": redactor.redact_text(detail)[:600],
            "status": "candidate",
        })

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request", {}) or {}
        resp = entry.get("response", {}) or {}
        url = str(req.get("url") or "")
        if not url:
            continue
        is_https = url.lower().startswith("https://")
        resp_headers_list = resp.get("headers", []) or []
        headers_lower: Dict[str, List[str]] = {}
        for h in resp_headers_list:
            if not isinstance(h, dict):
                continue
            name = str(h.get("name") or "").strip().lower()
            val = str(h.get("value") or "").strip()
            if name:
                headers_lower.setdefault(name, []).append(val)

        # 1. Missing security headers on HTML/API responses
        status_code = int(resp.get("status") or 0)
        if 200 <= status_code < 400:
            if is_https and "strict-transport-security" not in headers_lower:
                add_issue("missing_hsts", "low", "Missing Strict-Transport-Security (HSTS) header", url, "HTTPS response lacks HSTS header.")
            if "content-security-policy" not in headers_lower:
                add_issue("missing_csp", "low", "Missing Content-Security-Policy (CSP) header", url, "Response does not declare a Content-Security-Policy.")
            if "x-content-type-options" not in headers_lower:
                add_issue("missing_xcto", "info", "Missing X-Content-Type-Options header", url, "Response omits X-Content-Type-Options: nosniff.")

        # 2. Permissive CORS
        acao = " ".join(headers_lower.get("access-control-allow-origin", []))
        acac = " ".join(headers_lower.get("access-control-allow-credentials", [])).lower()
        if acao == "*" and acac == "true":
            add_issue(
                "permissive_cors",
                "high",
                "Permissive CORS wildcard with Access-Control-Allow-Credentials",
                url,
                "Response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
            )
        elif acao and acao != "*" and acac == "true":
            req_origin = next(
                (str(h.get("value") or "") for h in (req.get("headers", []) or []) if isinstance(h, dict) and str(h.get("name") or "").lower() == "origin"),
                "",
            )
            if req_origin and req_origin == acao:
                add_issue(
                    "reflected_cors_origin",
                    "medium",
                    "Reflected Origin header with Access-Control-Allow-Credentials",
                    url,
                    f"Response reflected Origin '{req_origin}' with credentials enabled; review allowlist enforcement.",
                )

        # 3. Insecure Set-Cookie attributes
        for cookie_hdr in headers_lower.get("set-cookie", []):
            cookie_name = cookie_hdr.split("=", 1)[0].strip() or "cookie"
            lower_cookie = cookie_hdr.lower()
            missing_flags = []
            if "httponly" not in lower_cookie:
                missing_flags.append("HttpOnly")
            if is_https and "secure" not in lower_cookie:
                missing_flags.append("Secure")
            if "samesite" not in lower_cookie:
                missing_flags.append("SameSite")
            if missing_flags:
                add_issue(
                    f"cookie_flags_{cookie_name}",
                    "medium" if any(tok in cookie_name.lower() for tok in ("sess", "auth", "token", "sid", "jwt")) else "low",
                    f"Cookie '{cookie_name}' missing {', '.join(missing_flags)}",
                    url,
                    f"Set-Cookie for '{cookie_name}' omitted: {', '.join(missing_flags)}.",
                )

        # 4. Server/framework version disclosure
        for hdr in ("x-powered-by", "x-aspnet-version", "server"):
            for val in headers_lower.get(hdr, []):
                if re.search(r"\d+\.\d+", val):
                    add_issue(
                        f"version_disclosure_{hdr}",
                        "info",
                        f"Verbose version header '{hdr}'",
                        url,
                        f"Header {hdr}: {val}",
                    )

        # 5. Stack traces & SQL/framework error leakage
        body_text = str((resp.get("content") or {}).get("text") or "")[:100_000]
        if body_text:
            for sig_name, pattern in _ERROR_SIGNATURES:
                if pattern.search(body_text):
                    add_issue(
                        f"error_leak_{sig_name}",
                        "medium",
                        f"Potential error/stack-trace leakage ({sig_name})",
                        url,
                        f"Response body matched {sig_name} signature; verify in context.",
                    )

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in issues[:25]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.HTTP_EXCHANGE,
                title=f"Passive HAR observation: {item['title'][:100]}",
                raw_content=f"URL: {item['url']}\nCheck: {item['kind']}\nDetail: {item['detail']}\nMode: passive_offline_har",
                source_ref="har_passive_auditor",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"],
                    category="security_misconfiguration" if "cors" not in item["kind"] else "cors_misconfiguration",
                    severity=Severity(item["severity"]),
                    confidence=Confidence.LOW,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=item["detail"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "entries_audited": len(entries),
        "issue_count": len(issues),
        "issues": issues,
        "created_candidate_findings": created_findings,
        "network_used": False,
        "notice": "Passive HAR audit only; no live HTTP requests were sent. Review all candidates manually.",
    }
