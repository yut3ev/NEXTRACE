"""Deep JWT & Session Token Security Analyzer (Offline).

Decodes JWT headers and payloads locally (without contacting any target or
verifying external signatures) to identify high-impact authentication and
cryptographic weaknesses:
  - alg: none / unsigned tokens (Critical)
  - Dangerous header parameters: jku, x5u, embedded jwk, path-like kid (High)
  - Missing expiration (exp) or excessive lifetime > 30 days (Medium)
  - Missing audience/issuer scoping (aud/iss) (Low)
  - Sensitive data / secrets / privilege flags exposed in unencrypted payload (High/Medium)

Raw signatures and secret claim values are always redacted before persistence.
"""
from __future__ import annotations

import base64
import json
import re
import time
from typing import Any, Dict, List, Optional

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*)(?![A-Za-z0-9_-])")
_SENSITIVE_CLAIM_RE = re.compile(r"(password|passwd|secret|api[_-]?key|private[_-]?key|ssn|credit[_-]?card|cvv|access[_-]?token)", re.I)
_PRIVILEGE_CLAIM_RE = re.compile(r"^(role|roles|is_?admin|admin|permissions|scopes|tier|privilege)$", re.I)


def _b64url_decode_json(segment: str) -> Optional[Dict[str, Any]]:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def extract_jwts_from_text(raw_text: str) -> List[str]:
    found: List[str] = []
    seen: set[str] = set()
    for match in _JWT_RE.findall(raw_text or ""):
        if match not in seen:
            seen.add(match)
            found.append(match)
            if len(found) >= 25:
                break
    return found


def analyze_jwts(
    raw_text: str,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    tokens = extract_jwts_from_text(raw_text)
    inspected: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    now = int(time.time())

    for idx, token in enumerate(tokens, 1):
        parts = token.split(".")
        if len(parts) != 3:
            continue
        header = _b64url_decode_json(parts[0])
        payload = _b64url_decode_json(parts[1])
        sig = parts[2]
        if header is None or payload is None:
            continue

        alg = str(header.get("alg") or "")
        token_issues: List[Dict[str, Any]] = []

        def add_issue(kind: str, severity: str, title: str, detail: str) -> None:
            item = {"token_index": idx, "kind": kind, "severity": severity, "title": title, "detail": detail}
            token_issues.append(item)
            issues.append(item)

        if alg.lower() == "none" or not sig:
            add_issue("jwt_alg_none", "critical", "Unsigned JWT or 'alg: none' accepted/issued", f"Token #{idx} uses alg='{alg or 'empty'}' with {'empty' if not sig else 'present'} signature.")

        for risky_hdr in ("jku", "x5u", "jwk"):
            if risky_hdr in header:
                add_issue(f"jwt_header_{risky_hdr}", "high", f"JWT contains high-risk '{risky_hdr}' header parameter", f"Token #{idx} declares '{risky_hdr}'; verify server strictly allowlists key sources to prevent signature forgery or SSRF.")

        kid = header.get("kid")
        if isinstance(kid, str) and any(ch in kid for ch in ("/", "\\", "..", "'", '"', ";")):
            add_issue("jwt_suspicious_kid", "high", "JWT 'kid' header contains path/injection-sensitive characters", f"Token #{idx} has suspicious kid format; verify server does not pass kid to filesystem or SQL queries.")

        if alg.upper().startswith("HS") and ("kid" in header or "jku" in header):
            add_issue("jwt_alg_confusion_surface", "medium", "HMAC JWT with key-selector header (algorithm confusion review)", f"Token #{idx} uses {alg} alongside key selector headers; confirm strict algorithm pinning.")

        exp = payload.get("exp")
        iat = payload.get("iat")
        if exp is None:
            add_issue("jwt_missing_exp", "medium", "JWT lacks 'exp' expiration claim", f"Token #{idx} has no expiration timestamp; compromised tokens may remain valid indefinitely.")
        elif isinstance(exp, (int, float)):
            lifetime = (exp - iat) if isinstance(iat, (int, float)) else (exp - now)
            if lifetime > 30 * 86400:
                add_issue("jwt_long_lifetime", "low", "JWT has excessive validity window (>30 days)", f"Token #{idx} validity span is ~{int(lifetime // 86400)} days.")

        if "aud" not in payload or "iss" not in payload:
            add_issue("jwt_missing_iss_aud", "low", "JWT omits 'iss' or 'aud' scoping claims", f"Token #{idx} is missing issuer/audience binding; review cross-service token replay risk.")

        sensitive_keys = [k for k in payload.keys() if _SENSITIVE_CLAIM_RE.search(str(k))]
        if sensitive_keys:
            add_issue("jwt_sensitive_payload", "high", f"Sensitive claim(s) exposed in unencrypted JWT payload ({', '.join(sensitive_keys[:4])})", "JWT payloads are Base64URL-encoded (not encrypted) and readable by clients/intermediaries.")

        priv_keys = [k for k in payload.keys() if _PRIVILEGE_CLAIM_RE.match(str(k))]
        if priv_keys:
            add_issue("jwt_privilege_claims", "info", f"Authorization claims present in JWT ({', '.join(priv_keys[:4])})", "Verify server enforces signature & claim integrity rather than trusting client-modifiable role claims.")

        # Redact payload values for safe return
        safe_payload_keys = {str(k): ("[REDACTED]" if _SENSITIVE_CLAIM_RE.search(str(k)) else type(v).__name__) for k, v in payload.items()}
        inspected.append({
            "token_index": idx,
            "alg": alg or "unknown",
            "header_keys": sorted(str(k) for k in header.keys()),
            "payload_schema": safe_payload_keys,
            "issue_count": len(token_issues),
        })

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in issues:
            if item["severity"] == "info":
                continue
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"JWT audit: {item['title'][:100]}",
                raw_content=f"Check: {item['kind']}\nSeverity: {item['severity']}\nDetail: {item['detail']}\nNote: Raw JWT signature stripped for safety.",
                source_ref="jwt_deep_analyzer",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"],
                    category="authentication_jwt",
                    severity=Severity(item["severity"]),
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=item["detail"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "tokens_found": len(inspected),
        "issue_count": len(issues),
        "tokens": inspected,
        "issues": issues,
        "created_candidate_findings": created_findings,
        "network_used": False,
        "notice": "Offline JWT structural audit complete. Raw token signatures are never stored.",
    }
