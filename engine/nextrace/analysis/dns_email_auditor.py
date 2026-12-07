"""DNS & Email Security Posture Auditor (SPF, DMARC, CAA).

Checks domain-level DNS TXT/CAA security controls and generates redacted,
evidence-backed candidate findings with actionable remediation guidance.
Supports an injectable resolver for deterministic offline unit tests.
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any, Callable, Dict, List, Optional
import urllib.request

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _default_doh_resolve(name: str, rtype: str, timeout: float = 5.0) -> List[str]:
    """Queries public DoH JSON endpoint for TXT/CAA records without external binaries."""
    url = f"https://dns.google/resolve?name={name}&type={rtype}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "NEXTRACE-DNS-Auditor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(65_536).decode("utf-8", errors="replace"))
            answers = payload.get("Answer") or []
            return [str(a.get("data", "")).strip().strip('"') for a in answers if a.get("data")]
    except Exception:
        return []


def audit_dns_email_posture(
    domain: str,
    *,
    program_id: Optional[str] = None,
    scope_guard: Optional[ScopeGuard] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
    resolver: Optional[Callable[[str, str], List[str]]] = None,
) -> Dict[str, Any]:
    """Audits SPF, DMARC, and CAA DNS records for a domain."""
    clean_domain = domain.strip().lower().rstrip(".")
    if not clean_domain or _is_ip_literal(clean_domain) or clean_domain in {"localhost"}:
        return {
            "domain": clean_domain,
            "skipped": True,
            "reason": "DNS/Email posture audit applies to domain names, not IP/localhost literals.",
            "records": {"spf": [], "dmarc": [], "caa": []},
            "issues": [],
            "issue_count": 0,
            "persisted_finding_ids": [],
        }

    if scope_guard is not None:
        decision = scope_guard.evaluate(clean_domain)
        if not decision.is_in_scope:
            raise PermissionError(f"DNS audit denied: {decision.denial_reason or 'Domain is outside program scope'}")
        clean_domain = decision.canonical_host

    resolve = resolver or _default_doh_resolve
    txt_records = resolve(clean_domain, "TXT")
    dmarc_records = resolve(f"_dmarc.{clean_domain}", "TXT")
    caa_records = resolve(clean_domain, "CAA")

    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc_valid = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]

    issues: List[Dict[str, Any]] = []

    # 1. SPF Analysis
    if not spf_records:
        issues.append({
            "rule_id": "dns-missing-spf",
            "title": f"Missing SPF Record on {clean_domain}",
            "category": "dns_email_security",
            "severity": Severity.MEDIUM,
            "cwe": "CWE-290",
            "impact": "Without an SPF TXT record, mail servers cannot verify authorized senders, increasing domain spoofing and phishing risk.",
            "remediation_md": (
                f"1. Publish an SPF TXT record on `{clean_domain}` listing only authorized mail servers.\n"
                "2. End the policy with `-all` (hardfail) or `~all` (softfail), e.g. `v=spf1 include:_spf.yourmail.example -all`.\n"
                "3. Keep DNS lookups under the RFC 7208 limit of 10."
            ),
        })
    else:
        spf_joined = " ".join(spf_records).lower()
        if "+all" in spf_joined:
            issues.append({
                "rule_id": "dns-spf-plus-all",
                "title": f"Permissive SPF Policy (+all) on {clean_domain}",
                "category": "dns_email_security",
                "severity": Severity.HIGH,
                "cwe": "CWE-290",
                "impact": "An SPF record ending in `+all` explicitly authorizes every host on the internet to send mail as this domain.",
                "remediation_md": f"Replace `+all` with `-all` (hardfail) in the SPF TXT record for `{clean_domain}`.",
            })
        elif "?all" in spf_joined:
            issues.append({
                "rule_id": "dns-spf-neutral-all",
                "title": f"Weak Neutral SPF Policy (?all) on {clean_domain}",
                "category": "dns_email_security",
                "severity": Severity.LOW,
                "cwe": "CWE-290",
                "impact": "A neutral `?all` SPF mechanism does not instruct receivers to reject unauthorized senders.",
                "remediation_md": f"Tighten the SPF TXT record for `{clean_domain}` from `?all` to `~all` or `-all`.",
            })

    # 2. DMARC Analysis
    if not dmarc_valid:
        issues.append({
            "rule_id": "dns-missing-dmarc",
            "title": f"Missing DMARC Policy (_dmarc.{clean_domain})",
            "category": "dns_email_security",
            "severity": Severity.MEDIUM,
            "cwe": "CWE-290",
            "impact": "No DMARC TXT record exists to enforce SPF/DKIM alignment or report spoofing attempts.",
            "remediation_md": (
                f"1. Publish a TXT record at `_dmarc.{clean_domain}`.\n"
                f"2. Start with monitoring (`v=DMARC1; p=none; rua=mailto:dmarc@{clean_domain}`), then enforce `p=quarantine` or `p=reject`."
            ),
        })
    else:
        dmarc_l = " ".join(dmarc_valid).lower()
        if "p=none" in dmarc_l:
            issues.append({
                "rule_id": "dns-dmarc-none",
                "title": f"DMARC Policy in Monitoring-Only Mode (p=none) on {clean_domain}",
                "category": "dns_email_security",
                "severity": Severity.LOW,
                "cwe": "CWE-290",
                "impact": "DMARC `p=none` collects reports but does not block spoofed emails failing SPF/DKIM.",
                "remediation_md": f"After reviewing aggregate reports, upgrade `_dmarc.{clean_domain}` from `p=none` to `p=quarantine` or `p=reject`.",
            })

    # 3. CAA Record Analysis
    if not caa_records:
        issues.append({
            "rule_id": "dns-missing-caa",
            "title": f"Missing DNS CAA Record on {clean_domain}",
            "category": "dns_email_security",
            "severity": Severity.LOW,
            "cwe": "CWE-295",
            "impact": "Without a CAA record, any public Certificate Authority may issue TLS certificates for this domain.",
            "remediation_md": (
                f"Publish CAA records on `{clean_domain}` restricting certificate issuance to your chosen CA(s), "
                "e.g. `0 issue \"letsencrypt.org\"` and `0 iodef \"mailto:security@example.com\"`."
            ),
        })

    redactor = RedactionEngine()
    persisted_ids: List[str] = []
    if create_candidates and program_id and finding_repo and evidence_repo:
        evidence_blob = json.dumps(
            {"domain": clean_domain, "spf": spf_records, "dmarc": dmarc_valid, "caa": caa_records},
            indent=2,
        )
        for item in issues:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"DNS/Email Posture: {item['rule_id']} ({clean_domain})",
                raw_content=evidence_blob,
                source_ref=f"dns_email_auditor:{clean_domain}",
            )
            f = finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=redactor.redact_text(item["title"])[:280],
                    category=item["category"],
                    severity=item["severity"],
                    confidence=Confidence.HIGH,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=f"[{item['cwe']}] {item['impact']}",
                    remediation_md=item["remediation_md"],
                    evidence_ids=[ev.id],
                )
            )
            persisted_ids.append(f.id)

    return {
        "domain": clean_domain,
        "skipped": False,
        "records": {"spf": spf_records, "dmarc": dmarc_valid, "caa": caa_records},
        "issue_count": len(issues),
        "persisted_finding_ids": persisted_ids,
        "issues": [
            {
                "rule_id": i["rule_id"],
                "title": i["title"],
                "category": i["category"],
                "severity": i["severity"].value,
                "cwe": i["cwe"],
                "impact": i["impact"],
                "remediation_md": i["remediation_md"],
            }
            for i in issues
        ],
    }
