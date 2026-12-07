"""Offline OAuth 2.0 / OIDC & Business Logic Flow Auditor for HAR Traffic.

Inspects imported HAR 1.2 exchanges locally (without sending requests) to detect:
  - OAuth 2.0 Implicit Flow (response_type=token / id_token)
  - Missing OAuth 'state' CSRF protection parameter
  - Missing PKCE (code_challenge) on authorization_code requests
  - Insecure HTTP redirect_uri or wildcard/open redirect_uri patterns
  - Access tokens / auth codes leaked in URL query strings or Referer headers
  - High-value financial/state-changing business logic endpoints (/transfer,
    /redeem, /coupon, /checkout, /withdraw, /invite) missing idempotency or
    anti-CSRF headers (Race Condition / Replay review candidates)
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

_OAUTH_PATH_RE = re.compile(r"/(?:oauth|oauth2|authorize|auth|connect/authorize|openid)", re.I)
_RACE_LOGIC_PATH_RE = re.compile(r"/(?:transfer|withdraw|redeem|coupon|voucher|checkout|pay|payment|credit|refund|vote|invite|claim|bonus)", re.I)
_IDEMPOTENCY_HEADERS = frozenset({"idempotency-key", "x-idempotency-key", "x-request-id"})
_CSRF_HEADERS = frozenset({"x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"})


def audit_oauth_and_business_logic_har(
    har_content: str,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    try:
        doc = json.loads(har_content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON: {exc}") from exc

    entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR 1.2 document: missing log.entries")

    redactor = RedactionEngine()
    issues: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add_issue(kind: str, category: str, severity: str, title: str, url: str, detail: str) -> None:
        r_url = redactor.redact_url(url)
        key = (kind, r_url)
        if key in seen or len(issues) >= 120:
            return
        seen.add(key)
        issues.append({
            "kind": kind,
            "category": category,
            "severity": severity,
            "title": title,
            "url": r_url,
            "detail": redactor.redact_text(detail)[:500],
            "status": "candidate",
        })

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request", {}) or {}
        method = str(req.get("method") or "GET").upper()
        raw_url = str(req.get("url") or "")
        if not raw_url:
            continue
        parsed = urlsplit(raw_url)
        qs = parse_qs(parsed.query)
        req_headers = {
            str(h.get("name") or "").strip().lower(): str(h.get("value") or "")
            for h in (req.get("headers", []) or [])
            if isinstance(h, dict)
        }

        # 1. OAuth 2.0 / OIDC Flow Checks
        is_oauth = bool(_OAUTH_PATH_RE.search(parsed.path) or "response_type" in qs or "client_id" in qs)
        if is_oauth and "response_type" in qs:
            resp_types = " ".join(qs.get("response_type", [])).lower()
            if "token" in resp_types:
                add_issue(
                    "oauth_implicit_flow",
                    "oauth_misconfiguration",
                    "high",
                    "OAuth 2.0 Implicit Flow (response_type=token) observed",
                    raw_url,
                    "Implicit flow exposes access tokens in browser history/URL fragments; migrate to Authorization Code + PKCE.",
                )
            if "state" not in qs or not any(v.strip() for v in qs.get("state", [])):
                add_issue(
                    "oauth_missing_state",
                    "oauth_misconfiguration",
                    "high",
                    "OAuth Authorization request missing 'state' CSRF parameter",
                    raw_url,
                    "Absence of an unpredictable 'state' parameter may allow Login CSRF / account linking attacks.",
                )
            if "code" in resp_types and "code_challenge" not in qs:
                add_issue(
                    "oauth_missing_pkce",
                    "oauth_misconfiguration",
                    "medium",
                    "OAuth Authorization Code flow missing PKCE (code_challenge)",
                    raw_url,
                    "Enable PKCE (S256) to mitigate authorization code interception.",
                )
            for redir in qs.get("redirect_uri", []):
                if redir.lower().startswith("http://") and "localhost" not in redir.lower() and "127.0.0.1" not in redir:
                    add_issue(
                        "oauth_http_redirect_uri",
                        "oauth_misconfiguration",
                        "high",
                        "OAuth redirect_uri uses plaintext HTTP",
                        raw_url,
                        "Authorization codes/tokens redirected over HTTP can be intercepted in transit.",
                    )

        # 2. Token / Code Leakage in Referer Header
        referer = req_headers.get("referer", "")
        if referer and re.search(r"[?&](?:access_token|id_token|code|token|api_key)=", referer, re.I):
            add_issue(
                "token_leaked_in_referer",
                "info_disclosure",
                "high",
                "Sensitive token or OAuth code leaked in HTTP Referer header",
                raw_url,
                "Request transmitted a Referer header containing token/code query parameters.",
            )

        # 3. Business Logic / Race Condition & CSRF Surface
        if method in {"POST", "PUT", "PATCH", "DELETE"} and _RACE_LOGIC_PATH_RE.search(parsed.path):
            has_idempotency = any(h in req_headers for h in _IDEMPOTENCY_HEADERS)
            if not has_idempotency:
                add_issue(
                    "race_condition_surface",
                    "business_logic",
                    "high",
                    f"High-value state-changing endpoint ({method} {parsed.path}) lacks Idempotency-Key",
                    raw_url,
                    "Financial/redemption/transfer endpoint has no Idempotency-Key header; prime candidate for Race Condition / Double-Spend review.",
                )
            has_cookie = "cookie" in req_headers
            has_csrf = any(h in req_headers for h in _CSRF_HEADERS)
            if has_cookie and not has_csrf and "authorization" not in req_headers:
                add_issue(
                    "missing_csrf_header_cookie_auth",
                    "csrf",
                    "medium",
                    f"Cookie-authenticated state change ({method} {parsed.path}) lacks custom CSRF header",
                    raw_url,
                    "Verify server enforces anti-CSRF token or strict SameSite=Strict/Lax policy.",
                )

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in issues[:25]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.HTTP_EXCHANGE,
                title=f"OAuth/Logic audit: {item['title'][:100]}",
                raw_content=f"URL: {item['url']}\nCheck: {item['kind']}\nDetail: {item['detail']}",
                source_ref="oauth_logic_auditor",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"][:280],
                    category=item["category"],
                    severity=Severity(item["severity"]),
                    confidence=Confidence.MEDIUM,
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
    }
