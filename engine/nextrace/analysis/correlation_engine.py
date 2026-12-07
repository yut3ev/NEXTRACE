"""Cross-Source Attack Chain & Security Posture Correlation Engine.

Synthesizes multi-step risk chains across persisted program findings, assets,
technologies, and CVE/KEV hypotheses so researchers immediately see how
individual weaknesses compound into high-impact scenarios.
"""
from __future__ import annotations

from typing import Any, Dict, List, Sequence

from nextrace.analysis.cve_matcher import match_local_cves
from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset, Finding


def synthesize_attack_chains(
    assets: Sequence[Asset],
    findings: Sequence[Finding],
    cve_hypotheses: Sequence[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Correlates recorded findings and assets into actionable multi-step risk chains."""
    cves = list(cve_hypotheses) if cve_hypotheses is not None else match_local_cves(assets=assets)["hypotheses"]
    chains: List[Dict[str, Any]] = []

    by_category: Dict[str, List[Finding]] = {}
    for f in findings:
        by_category.setdefault((f.category or "").lower(), []).append(f)

    def has_cat(*cats: str) -> List[Finding]:
        matched: List[Finding] = []
        for c in cats:
            matched.extend(by_category.get(c.lower(), []))
        return matched

    # Chain 1: Account Takeover / Cross-Origin Session Theft
    cors_hits = has_cat("cors_misconfiguration")
    session_hits = has_cat("session_management", "authentication_jwt")
    if cors_hits and session_hits:
        chains.append({
            "id": "chain-ato-cors-session",
            "title": "Cross-Origin Session / Account Takeover Chain",
            "severity": "critical",
            "steps": [
                f"Permissive CORS ({cors_hits[0].title})",
                f"Weak Session/JWT Control ({session_hits[0].title})",
                "Combined impact: untrusted origin may read authenticated user data or hijack session tokens.",
            ],
            "finding_ids": [f.id for f in (cors_hits[:2] + session_hits[:2])],
            "verification_priority": "P0",
        })

    # Chain 2: Cross-Tenant Data Exposure & Privilege Escalation
    bola_hits = has_cat("bola", "unprotected_operation")
    mass_assign_hits = has_cat("mass_assignment", "excessive_data_exposure")
    openapi_hits = [f for f in findings if "openapi" in f.title.lower() or "swagger" in f.title.lower()]
    if bola_hits and (mass_assign_hits or openapi_hits):
        supporting = mass_assign_hits[:2] + openapi_hits[:1]
        chains.append({
            "id": "chain-api-bola-escalation",
            "title": "API Discovery → BOLA / Privilege Escalation Chain",
            "severity": "critical",
            "steps": [
                f"API Surface / Schema Exposure ({supporting[0].title})",
                f"Authorization Boundary Weakness ({bola_hits[0].title})",
                "Combined impact: unauthorized cross-tenant record access or privilege modification.",
            ],
            "finding_ids": [f.id for f in (bola_hits[:2] + supporting[:2])],
            "verification_priority": "P0",
        })

    # Chain 3: Known Actively Exploited Stack (CISA KEV + Reachable Asset)
    kev_hits = [c for c in cves if c.get("cisa_kev")]
    reachable_urls = [a for a in assets if a.scope_status == ScopeStatus.IN_SCOPE and a.asset_type in {AssetType.URL, AssetType.ENDPOINT, AssetType.DOMAIN, AssetType.SUBDOMAIN}]
    if kev_hits and reachable_urls:
        chains.append({
            "id": "chain-cisa-kev-exposed",
            "title": f"Actively Exploited CISA KEV Component ({kev_hits[0]['cve']})",
            "severity": "critical",
            "steps": [
                f"Fingerprinted/Declared Component: {kev_hits[0]['package']} {kev_hits[0]['detected_version']}",
                f"CISA KEV Advisory: {kev_hits[0]['cve']} — {kev_hits[0]['summary']}",
                f"Verify exact deployed version & patch level across {len(reachable_urls)} in-scope asset(s).",
            ],
            "finding_ids": [],
            "verification_priority": "P0",
        })

    # Chain 4: Static Secret Exposure + Internal/Admin Surface
    secret_hits = has_cat("secret_exposure")
    admin_assets = [a for a in assets if any(tok in a.canonical_value.lower() for tok in ("admin", "internal", "staging", "graphql"))]
    if secret_hits and admin_assets:
        chains.append({
            "id": "chain-secret-internal-access",
            "title": "Exposed Credential Pattern + Privileged/Internal Surface",
            "severity": "high",
            "steps": [
                f"Static Secret Candidate ({secret_hits[0].title})",
                f"Privileged/Internal Asset ({admin_assets[0].display_value})",
                "Verify whether the redacted token grants access to internal or administrative APIs.",
            ],
            "finding_ids": [f.id for f in secret_hits[:2]],
            "verification_priority": "P1",
        })

    # Chain 5: Cloud IAM / Container Escape & Lateral Movement
    cloud_iac_hits = has_cat("cloud_iam_misconfiguration", "iac_misconfiguration")
    rce_or_secret = has_cat("sast_command_injection", "sast_deserialization", "secret_exposure")
    if cloud_iac_hits and rce_or_secret:
        chains.append({
            "id": "chain-cloud-iac-lateral-movement",
            "title": "Code/Secret Weakness → Cloud IAM / Container Privilege Escalation Chain",
            "severity": "critical",
            "steps": [
                f"Initial Foothold Candidate ({rce_or_secret[0].title})",
                f"Over-Privileged Cloud/Container Config ({cloud_iac_hits[0].title})",
                "Combined impact: workload compromise can escalate to host/cluster or cloud account takeover.",
            ],
            "finding_ids": [f.id for f in (rce_or_secret[:2] + cloud_iac_hits[:2])],
            "verification_priority": "P0",
        })

    # Chain 6: OAuth / Token Hijack via Open Redirect or CSP/XSS Weakness
    oauth_hits = has_cat("oauth_misconfiguration")
    client_hijack = has_cat("open_redirect", "csp_weakness", "sast_xss")
    if oauth_hits and client_hijack:
        chains.append({
            "id": "chain-oauth-token-hijack",
            "title": "OAuth Weakness + Open Redirect / Client-Side Script Bypass Chain",
            "severity": "critical",
            "steps": [
                f"OAuth Flow Weakness ({oauth_hits[0].title})",
                f"Redirect/Script Control Gap ({client_hijack[0].title})",
                "Combined impact: authorization codes or tokens may be exfiltrated to an attacker-controlled origin.",
            ],
            "finding_ids": [f.id for f in (oauth_hits[:2] + client_hijack[:2])],
            "verification_priority": "P0",
        })

    # Chain 7: SSRF / Cache Poisoning + Cloud / Internal Surface
    ssrf_cache_hits = has_cat("ssrf_surface", "cache_poisoning", "http_desync")
    if ssrf_cache_hits and (cloud_iac_hits or admin_assets):
        pivot_label = cloud_iac_hits[0].title if cloud_iac_hits else admin_assets[0].display_value
        chains.append({
            "id": "chain-ssrf-cache-internal-pivot",
            "title": "SSRF / Cache-Poisoning Surface → Internal or Cloud Metadata Pivot",
            "severity": "critical",
            "steps": [
                f"Edge / Request-Routing Surface ({ssrf_cache_hits[0].title})",
                f"Cloud/Internal Target Context ({pivot_label})",
                "Verify egress filtering, IMDSv2 enforcement, and cache-key isolation.",
            ],
            "finding_ids": [f.id for f in (ssrf_cache_hits[:2] + cloud_iac_hits[:1])],
            "verification_priority": "P0",
        })

    # Chain 8: CI/CD Supply-Chain Compromise
    cicd_hits = has_cat("cicd_misconfiguration")
    if cicd_hits:
        supporting_code = has_cat("secret_exposure", "cloud_iam_misconfiguration", "sast_command_injection")
        chains.append({
            "id": "chain-cicd-supply-chain",
            "title": "CI/CD Workflow Supply-Chain Compromise Chain",
            "severity": "critical" if supporting_code else "high",
            "steps": [
                f"CI/CD Pipeline Weakness ({cicd_hits[0].title})",
                (
                    f"Amplified by ({supporting_code[0].title})"
                    if supporting_code
                    else "Review workflow token scopes, PR trust boundaries, and action SHA pinning."
                ),
                "Combined impact: untrusted contributions or compromised actions can tamper with build artifacts or steal CI secrets.",
            ],
            "finding_ids": [f.id for f in (cicd_hits[:2] + supporting_code[:2])],
            "verification_priority": "P0" if supporting_code else "P1",
        })

    # Category coverage summary
    category_counts: Dict[str, int] = {
        cat: len(items) for cat, items in sorted(by_category.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    }

    # Deterministic Posture Score (100 = clean recorded posture, deducts for real recorded issues)
    sev_weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1, "unrated": 2}
    penalty = sum(sev_weights.get(f.severity.value, 2) for f in findings if f.status.value not in {"false_positive", "fixed"})
    penalty += len(kev_hits) * 20
    penalty += len(chains) * 10
    posture_score = max(0, min(100, 100 - penalty))

    return {
        "posture_score": posture_score,
        "chain_count": len(chains),
        "chains": chains,
        "category_breakdown": category_counts,
        "summary": {
            "critical_chains": sum(1 for c in chains if c["severity"] == "critical"),
            "high_chains": sum(1 for c in chains if c["severity"] == "high"),
            "active_findings": sum(1 for f in findings if f.status.value not in {"false_positive", "fixed"}),
            "distinct_categories": len(category_counts),
            "kev_alerts": len(kev_hits),
        },
        "notice": "Attack chains are deterministic correlations of recorded workspace candidates; confirm each link manually.",
    }
