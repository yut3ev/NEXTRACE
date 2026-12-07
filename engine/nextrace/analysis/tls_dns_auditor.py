"""TLS Certificate & Subdomain Takeover Posture Auditor.

Performs non-destructive TLS handshake inspection on an explicitly in-scope host
and offline/passive CNAME subdomain-takeover fingerprint matching.
"""
from __future__ import annotations

from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Callable, Dict, List, Optional, Sequence

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.http.client import ScopeDenialError
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

# Known cloud/SaaS CNAME patterns associated with dangling subdomain takeover review.
TAKEOVER_CNAME_FINGERPRINTS: tuple[tuple[str, str], ...] = (
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku"),
    (".s3.amazonaws.com", "AWS S3"),
    (".s3-website", "AWS S3 Static Website"),
    (".azurewebsites.net", "Azure App Service"),
    (".cloudapp.azure.com", "Azure CloudApp"),
    (".trafficmanager.net", "Azure Traffic Manager"),
    (".fastly.net", "Fastly CDN"),
    (".myshopify.com", "Shopify"),
    (".pantheonsite.io", "Pantheon"),
    (".zendesk.com", "Zendesk"),
    (".unbouncepages.com", "Unbounce"),
    (".bitbucket.io", "Bitbucket"),
    (".netlify.app", "Netlify"),
    (".vercel.app", "Vercel"),
)


def inspect_cname_takeover_candidates(records: Sequence[Dict[str, str]], scope_guard: ScopeGuard) -> List[Dict[str, Any]]:
    """Checks CNAME records offline against known dangling-service provider patterns."""
    candidates: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in records:
        host = str(row.get("host") or "").strip().lower().rstrip(".")
        cname = str(row.get("cname") or "").strip().lower().rstrip(".")
        if not host or not cname:
            continue
        if not scope_guard.evaluate(host).is_in_scope:
            continue
        for suffix, provider in TAKEOVER_CNAME_FINGERPRINTS:
            if cname.endswith(suffix) or suffix in cname:
                key = (host, cname)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append({
                    "host": host,
                    "cname": cname,
                    "provider": provider,
                    "severity": "high",
                    "status": "candidate",
                    "detail": f"'{host}' points via CNAME to {provider} ('{cname}'); verify whether the upstream service is claimed.",
                })
                break
    return candidates


def _default_tls_probe(host: str, port: int, timeout: float) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            cipher = tls_sock.cipher()
            return {
                "protocol": tls_sock.version() or "unknown",
                "cipher": cipher[0] if cipher else "unknown",
                "cipher_bits": cipher[2] if cipher else 0,
                "not_after": cert.get("notAfter", ""),
                "subject": str(cert.get("subject", "")),
                "issuer": str(cert.get("issuer", "")),
                "san_count": len(cert.get("subjectAltName", []) or []),
            }


def audit_tls_posture(
    program_id: str,
    host: str,
    scope_guard: ScopeGuard,
    *,
    port: int = 443,
    timeout: float = 8.0,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = True,
    tls_probe: Optional[Callable[[str, int, float], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    decision = scope_guard.evaluate(f"https://{host}:{port}")
    if not decision.is_in_scope:
        raise ScopeDenialError(f"TLS audit denied: {decision.denial_reason or 'Host is outside program scope'}")
    canonical_host = decision.canonical_host
    probe_fn = tls_probe or _default_tls_probe
    info = probe_fn(canonical_host, port, timeout)

    issues: List[Dict[str, Any]] = []
    proto = str(info.get("protocol") or "")
    if proto in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        issues.append({
            "kind": "deprecated_tls_protocol",
            "severity": "high",
            "title": f"Deprecated TLS Protocol ({proto}) negotiated on {canonical_host}:{port}",
            "detail": f"Server negotiated {proto} which is deprecated and vulnerable to protocol downgrade attacks.",
        })

    cipher_name = str(info.get("cipher") or "")
    if any(weak in cipher_name.upper() for weak in ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT")):
        issues.append({
            "kind": "weak_tls_cipher",
            "severity": "high",
            "title": f"Weak TLS Cipher ({cipher_name}) negotiated on {canonical_host}:{port}",
            "detail": f"Server negotiated weak cipher suite {cipher_name}.",
        })

    not_after_raw = str(info.get("not_after") or "")
    days_remaining: Optional[int] = None
    if not_after_raw:
        try:
            expiry = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (expiry - datetime.now(timezone.utc)).days
            if days_remaining < 0:
                issues.append({
                    "kind": "expired_tls_certificate",
                    "severity": "high",
                    "title": f"Expired TLS Certificate on {canonical_host}:{port}",
                    "detail": f"Certificate expired {abs(days_remaining)} day(s) ago ({not_after_raw}).",
                })
            elif days_remaining <= 14:
                issues.append({
                    "kind": "expiring_tls_certificate",
                    "severity": "low",
                    "title": f"TLS Certificate Expiring Soon ({days_remaining}d) on {canonical_host}:{port}",
                    "detail": f"Certificate expires on {not_after_raw}.",
                })
        except ValueError:
            pass

    created_findings = 0
    if create_candidates and finding_repo is not None and evidence_repo is not None:
        for item in issues:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"TLS audit: {item['title'][:100]}",
                raw_content=f"Host: {canonical_host}:{port}\nProtocol: {proto}\nCipher: {cipher_name}\nNotAfter: {not_after_raw}\nDetail: {item['detail']}",
                source_ref="tls_posture_auditor",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"],
                    category="cryptographic_tls",
                    severity=Severity(item["severity"]),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=item["detail"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "host": canonical_host,
        "port": port,
        "protocol": proto,
        "cipher": cipher_name,
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "issue_count": len(issues),
        "issues": issues,
        "created_candidate_findings": created_findings,
    }
