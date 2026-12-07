"""Offline CI/CD Workflow & Supply-Chain Security Auditor.

Statically analyzes GitHub Actions workflows (.yml/.yaml), GitLab CI configs,
and package.json lifecycle hooks to identify high-impact supply-chain risks
such as Pwn Requests (pull_request_target + untrusted checkout), expression
injection in shell scripts, unpinned third-party actions, overly broad
GITHUB_TOKEN permissions, and suspicious install hooks.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"""\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message)\s*\}\}""",
    re.IGNORECASE,
)
_UNPINNED_ACTION_RE = re.compile(
    r"""^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([A-Za-z0-9_.-]+)\s*$""",
    re.IGNORECASE,
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_CURL_PIPE_SH_RE = re.compile(r"""(?:curl|wget)\s+[^\n|]{3,}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b""", re.IGNORECASE)
_SUSPICIOUS_HOOK_RE = re.compile(r"""(?:curl|wget|powershell|invoke-webrequest|nc\s|bash\s+-c|eval\s*\(|child_process|base64\s+-d)""", re.IGNORECASE)


def audit_cicd_config(
    content: str,
    filename: str = ".github/workflows/ci.yml",
    *,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    persist_findings: bool = False,
) -> Dict[str, Any]:
    """Audits CI/CD workflow YAML or package.json for supply-chain weaknesses."""
    redactor = RedactionEngine()
    hits: List[Dict[str, Any]] = []
    lines = content.splitlines()

    # 1. Dangerous pull_request_target combined with PR head checkout (Pwn Request)
    has_prt = bool(re.search(r"\bpull_request_target\b", content))
    has_pr_head_checkout = bool(
        re.search(r"""ref:\s*["']?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}""", content)
    )
    if has_prt and has_pr_head_checkout:
        hits.append({
            "rule_id": "cicd-pwn-request",
            "title": f"GitHub Actions Pwn Request: pull_request_target + PR head checkout ({filename})",
            "category": "cicd_misconfiguration",
            "severity": Severity.CRITICAL,
            "cwe": "CWE-829",
            "line": 1,
            "snippet": "pull_request_target combined with actions/checkout of github.event.pull_request.head",
            "impact": "Untrusted fork PR code executes with write token and repository secrets; isolate untrusted builds in pull_request.",
        })

    # 2. Overly broad workflow permissions
    for line_no, line in enumerate(lines, start=1):
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue

        if re.search(r"""\bpermissions:\s*write-all\b""", line, re.IGNORECASE):
            hits.append({
                "rule_id": "cicd-write-all-permissions",
                "title": f"Overly Broad CI Token Permissions (write-all) ({filename}:{line_no})",
                "category": "cicd_misconfiguration",
                "severity": Severity.HIGH,
                "cwe": "CWE-269",
                "line": line_no,
                "snippet": redactor.redact_text(clean[:200]),
                "impact": "Granting write-all to GITHUB_TOKEN allows any compromised step to modify code, releases, and packages.",
            })

        if _UNTRUSTED_GHA_EXPR_RE.search(line):
            hits.append({
                "rule_id": "cicd-expression-injection",
                "title": f"GitHub Actions Script Expression Injection ({filename}:{line_no})",
                "category": "cicd_misconfiguration",
                "severity": Severity.CRITICAL,
                "cwe": "CWE-78",
                "line": line_no,
                "snippet": redactor.redact_text(clean[:220]),
                "impact": "Interpolating untrusted PR/issue metadata directly inside shell commands enables arbitrary command execution in CI; pass via env: instead.",
            })

        if _CURL_PIPE_SH_RE.search(line):
            hits.append({
                "rule_id": "cicd-curl-pipe-shell",
                "title": f"Unverified Remote Script Execution (curl/wget | sh) ({filename}:{line_no})",
                "category": "cicd_misconfiguration",
                "severity": Severity.HIGH,
                "cwe": "CWE-829",
                "line": line_no,
                "snippet": redactor.redact_text(clean[:220]),
                "impact": "Piping remote scripts directly into a shell without integrity checksums introduces supply-chain compromise risk.",
            })

        m_act = _UNPINNED_ACTION_RE.match(line)
        if m_act:
            action_name, ref = m_act.group(1), m_act.group(2)
            if not _SHA40_RE.match(ref):
                hits.append({
                    "rule_id": "cicd-unpinned-action",
                    "title": f"Unpinned Third-Party Action {action_name}@{ref} ({filename}:{line_no})",
                    "category": "cicd_misconfiguration",
                    "severity": Severity.MEDIUM,
                    "cwe": "CWE-829",
                    "line": line_no,
                    "snippet": redactor.redact_text(clean[:200]),
                    "impact": "Mutable tags/branches (e.g. @main, @v1) can be retargeted if an upstream repo is compromised; pin to a full 40-char commit SHA.",
                })

    # 3. package.json lifecycle script inspection
    if content.strip().startswith("{"):
        try:
            pkg = json.loads(content)
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    cmd = scripts.get(hook)
                    if isinstance(cmd, str) and _SUSPICIOUS_HOOK_RE.search(cmd):
                        hits.append({
                            "rule_id": "npm-suspicious-lifecycle-hook",
                            "title": f"Suspicious npm '{hook}' Lifecycle Script in {filename}",
                            "category": "cicd_misconfiguration",
                            "severity": Severity.HIGH,
                            "cwe": "CWE-829",
                            "line": 1,
                            "snippet": redactor.redact_text(f"{hook}: {cmd[:180]}"),
                            "impact": "Package install hooks execute automatically during npm install and are a common supply-chain persistence vector.",
                        })
        except json.JSONDecodeError:
            pass

    persisted_ids: List[str] = []
    if persist_findings and program_id and finding_repo and evidence_repo:
        for hit in hits[:40]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"CI/CD Audit: {hit['rule_id']} ({filename})",
                raw_content=f"File: {filename}\nRule: {hit['rule_id']} ({hit['cwe']})\nLine: {hit['line']}\nSnippet: {hit['snippet']}\nImpact: {hit['impact']}",
                source_ref=f"cicd_auditor:{filename}",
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
