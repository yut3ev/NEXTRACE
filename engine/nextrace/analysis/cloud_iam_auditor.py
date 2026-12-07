"""Offline Cloud IAM, Storage Policy & Terraform Misconfiguration Auditor.

Statically analyzes AWS IAM policy JSON, S3/GCS/Azure storage policies, and
Terraform (.tf / HCL) configurations to surface high-impact cloud security
weaknesses as redacted, evidence-backed candidate findings.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 9200, 1433, 5985, 5986}
_PRIVESC_IAM_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:createaccesskey",
    "iam:updateloginprofile",
    "sts:assumerole",
}

_TF_RULES: tuple[tuple[str, str, Severity, str, str, re.Pattern[str]], ...] = (
    (
        "tf-public-s3-acl",
        "Public Cloud Storage ACL in Terraform",
        Severity.CRITICAL,
        "CWE-284",
        "Storage bucket ACL grants public read/write access; restrict with private ACL and public access block.",
        re.compile(r"""\bacl\s*=\s*["'](?:public-read|public-read-write|authenticated-read)["']""", re.IGNORECASE),
    ),
    (
        "tf-public-access-block-disabled",
        "S3 Public Access Block Disabled in Terraform",
        Severity.HIGH,
        "CWE-284",
        "Disabling block_public_acls / block_public_policy / ignore_public_acls exposes storage to accidental public access.",
        re.compile(r"""\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b""", re.IGNORECASE),
    ),
    (
        "tf-unencrypted-storage",
        "Unencrypted Cloud Storage or Database in Terraform",
        Severity.HIGH,
        "CWE-311",
        "Storage or database encryption at rest is explicitly disabled.",
        re.compile(r"""\b(?:encrypted|storage_encrypted|kms_key_id)\s*=\s*(?:false|""|'')""", re.IGNORECASE),
    ),
    (
        "tf-open-security-group",
        "Unrestricted Internet Ingress (0.0.0.0/0 or ::/0) in Terraform",
        Severity.HIGH,
        "CWE-284",
        "Security group / firewall allows ingress from any IPv4/IPv6 address; verify port restrictions.",
        re.compile(r"""cidr_blocks\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0/0|::/0)["']""", re.IGNORECASE),
    ),
    (
        "tf-hardcoded-cloud-secret",
        "Hardcoded Cloud Credential or Secret in Terraform",
        Severity.CRITICAL,
        "CWE-798",
        "Hardcoded secret key, password, or access key detected in IaC; move to a secret manager or variable.",
        re.compile(r"""\b(?:secret_key|access_key|password|master_password|api_token)\s*=\s*["'][^"'$\s]{8,}["']""", re.IGNORECASE),
    ),
    (
        "tf-imdsv1-enabled",
        "AWS EC2 IMDSv1 Allowed (http_tokens = optional)",
        Severity.HIGH,
        "CWE-918",
        "Allowing IMDSv1 (http_tokens = optional) greatly amplifies SSRF impact to credential theft; enforce http_tokens = 'required'.",
        re.compile(r"""\bhttp_tokens\s*=\s*["']optional["']""", re.IGNORECASE),
    ),
)


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _audit_iam_json(data: Dict[str, Any], filename: str) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    statements = _as_list(data.get("Statement"))
    for idx, stmt in enumerate(statements, start=1):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "")).lower()
        if effect != "allow":
            continue

        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        principal = stmt.get("Principal")
        condition = stmt.get("Condition")

        has_wild_action = any(a in {"*", "*:*"} for a in actions)
        has_wild_resource = any(r == "*" for r in resources)

        if has_wild_action and has_wild_resource:
            hits.append({
                "rule_id": "iam-wildcard-admin",
                "title": f"IAM Wildcard Administrator Policy (*:* on *) in {filename} (Statement #{idx})",
                "category": "cloud_iam_misconfiguration",
                "severity": Severity.CRITICAL,
                "cwe": "CWE-269",
                "line": idx,
                "snippet": f"Statement #{idx}: Effect=Allow, Action=*, Resource=*",
                "impact": "Grants full administrative control over all cloud resources; apply least-privilege scoping.",
            })

        matched_privesc = sorted({a for a in actions if a in _PRIVESC_IAM_ACTIONS})
        if matched_privesc and has_wild_resource:
            hits.append({
                "rule_id": "iam-privesc-primitives",
                "title": f"IAM Privilege Escalation Actions ({', '.join(matched_privesc[:3])}) on Resource '*' in {filename}",
                "category": "cloud_iam_misconfiguration",
                "severity": Severity.CRITICAL,
                "cwe": "CWE-269",
                "line": idx,
                "snippet": f"Statement #{idx}: actions={matched_privesc[:5]}, resource=*",
                "impact": "Unscoped IAM privilege-escalation actions can allow principals to escalate to administrator privileges.",
            })

        is_public_principal = principal == "*" or (
            isinstance(principal, dict)
            and any(v == "*" or (isinstance(v, list) and "*" in v) for v in principal.values())
        )
        if is_public_principal and not condition:
            hits.append({
                "rule_id": "iam-public-principal-unconditioned",
                "title": f"Unconditioned Public Principal ('*') Policy in {filename} (Statement #{idx})",
                "category": "cloud_iam_misconfiguration",
                "severity": Severity.CRITICAL,
                "cwe": "CWE-284",
                "line": idx,
                "snippet": f"Statement #{idx}: Principal=*, Condition=None, Actions={actions[:4]}",
                "impact": "Any unauthenticated or external AWS principal may invoke the allowed actions without Condition guards.",
            })

        not_action = _as_list(stmt.get("NotAction"))
        if not_action and has_wild_resource:
            hits.append({
                "rule_id": "iam-notaction-wildcard",
                "title": f"Broad IAM NotAction Allow Policy on Resource '*' in {filename} (Statement #{idx})",
                "category": "cloud_iam_misconfiguration",
                "severity": Severity.HIGH,
                "cwe": "CWE-269",
                "line": idx,
                "snippet": f"Statement #{idx}: NotAction={not_action[:3]}, Resource=*",
                "impact": "Using Allow with NotAction implicitly grants every action not listed, including newly added cloud services.",
            })
    return hits


def audit_cloud_iam_config(
    content: str,
    filename: str = "policy.json",
    *,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    persist_findings: bool = False,
) -> Dict[str, Any]:
    """Audits Cloud IAM JSON, S3/GCS storage policies, or Terraform HCL offline."""
    redactor = RedactionEngine()
    hits: List[Dict[str, Any]] = []

    stripped = content.strip()
    parsed_json: Optional[Dict[str, Any]] = None
    if stripped.startswith("{"):
        try:
            candidate = json.loads(stripped)
            if isinstance(candidate, dict):
                parsed_json = candidate
        except json.JSONDecodeError:
            parsed_json = None

    if parsed_json is not None and "Statement" in parsed_json:
        hits.extend(_audit_iam_json(parsed_json, filename))

    lines = content.splitlines()
    for line_no, line in enumerate(lines, start=1):
        clean = line.strip()
        if not clean or clean.startswith(("#", "//")):
            continue
        for rule_id, title, severity, cwe, impact, pattern in _TF_RULES:
            if pattern.search(line):
                hits.append({
                    "rule_id": rule_id,
                    "title": f"{title} ({filename}:{line_no})",
                    "category": "cloud_iam_misconfiguration",
                    "severity": severity,
                    "cwe": cwe,
                    "line": line_no,
                    "snippet": redactor.redact_text(clean[:240]),
                    "impact": impact,
                })

    # Detect exposed sensitive ports combined with 0.0.0.0/0
    if re.search(r"""(?:0\.0\.0\.0/0|::/0)""", content):
        port_matches = re.findall(r"""\b(?:from_port|to_port|port)\s*=\s*(\d{1,5})\b""", content)
        exposed = sorted({int(p) for p in port_matches if int(p) in _SENSITIVE_PORTS})
        if exposed:
            hits.append({
                "rule_id": "tf-sensitive-port-internet",
                "title": f"Sensitive Admin/DB Port(s) {exposed} Exposed to Internet in {filename}",
                "category": "cloud_iam_misconfiguration",
                "severity": Severity.CRITICAL,
                "cwe": "CWE-284",
                "line": 1,
                "snippet": f"Exposed ports={exposed} with 0.0.0.0/0 or ::/0",
                "impact": "Exposing SSH, RDP, or database ports directly to the public internet enables brute-force and direct compromise.",
            })

    persisted_ids: List[str] = []
    if persist_findings and program_id and finding_repo and evidence_repo:
        for hit in hits[:40]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"Cloud IAM/IaC Audit: {hit['rule_id']} ({filename})",
                raw_content=f"File: {filename}\nRule: {hit['rule_id']} ({hit['cwe']})\nLine/Stmt: {hit['line']}\nSnippet: {hit['snippet']}\nImpact: {hit['impact']}",
                source_ref=f"cloud_iam_auditor:{filename}",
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
        "filename": filename,
        "finding_count": len(hits),
        "persisted_finding_ids": persisted_ids,
        "findings": [
            {
                "rule_id": h["rule_id"],
                "title": h["title"],
                "category": h["category"],
                "severity": h["severity"].value,
                "cwe": h["cwe"],
                "line": h["line"],
                "snippet": h["snippet"],
                "impact": h["impact"],
            }
            for h in hits
        ],
    }
