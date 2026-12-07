"""Offline Container, Dockerfile, docker-compose & Kubernetes IaC Security Auditor.

Identifies privilege escalation, container escape, secret exposure, and
supply-chain risks in local infrastructure definitions without network calls.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_IAC_RULES: tuple[Dict[str, Any], ...] = (
    {
        "id": "docker_socket_mount",
        "severity": "critical",
        "title": "Docker daemon socket (/var/run/docker.sock) mounted into container",
        "pattern": re.compile(r"/var/run/docker\.sock"),
        "detail": "Mounting docker.sock grants root-equivalent host control and trivial container escape.",
    },
    {
        "id": "container_privileged_mode",
        "severity": "critical",
        "title": "Container configured with privileged: true",
        "pattern": re.compile(r"\bprivileged\s*:\s*true\b", re.I),
        "detail": "Privileged containers disable Linux isolation and allow direct host kernel/device access.",
    },
    {
        "id": "host_namespace_sharing",
        "severity": "high",
        "title": "Host namespace sharing enabled (hostNetwork / hostPID / hostIPC)",
        "pattern": re.compile(r"\b(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b", re.I),
        "detail": "Sharing host namespaces weakens container isolation and exposes host processes/sockets.",
    },
    {
        "id": "allow_privilege_escalation",
        "severity": "high",
        "title": "Container permits privilege escalation (allowPrivilegeEscalation: true)",
        "pattern": re.compile(r"\ballowPrivilegeEscalation\s*:\s*true\b", re.I),
        "detail": "Explicitly set allowPrivilegeEscalation: false in Kubernetes securityContext.",
    },
    {
        "id": "dangerous_linux_capabilities",
        "severity": "high",
        "title": "Dangerous Linux capability granted (SYS_ADMIN / NET_ADMIN / ALL)",
        "pattern": re.compile(r"\b(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE)\b"),
        "detail": "Elevated Linux capabilities can enable container breakout or network interception.",
    },
    {
        "id": "dockerfile_curl_pipe_shell",
        "severity": "high",
        "title": "Unverified remote script piped directly to shell (curl/wget | sh)",
        "pattern": re.compile(r"(?:curl|wget)[^\n|]+\|\s*(?:sh|bash)\b", re.I),
        "detail": "Piping remote scripts to shell without checksum/signature verification introduces supply-chain risk.",
    },
    {
        "id": "dockerfile_secret_env_arg",
        "severity": "high",
        "title": "Potential secret baked into Dockerfile ENV/ARG layer",
        "pattern": re.compile(r"^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*\S+", re.I),
        "detail": "Secrets in ENV/ARG remain permanently embedded in image layers and history.",
    },
    {
        "id": "unpinned_latest_image",
        "severity": "low",
        "title": "Unpinned container image tag (:latest)",
        "pattern": re.compile(r"(?:^\s*FROM\s+\S+:latest\b|\bimage\s*:\s*['\"]?\S+:latest\b)", re.I),
        "detail": "Pin container images to immutable digests or explicit release versions.",
    },
)


def audit_iac_files(
    files: Sequence[Dict[str, str]],
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    if not isinstance(files, (list, tuple)) or not 1 <= len(files) <= 20:
        raise ValueError("files must contain between 1 and 20 Dockerfile/YAML/IaC files")

    issues: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for entry in files:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "manifest.yaml").strip()[:120]
        content = str(entry.get("content") or "")
        lines = content.splitlines()

        # Check Dockerfile missing USER instruction
        if "dockerfile" in name.lower() or any(ln.strip().upper().startswith("FROM ") for ln in lines[:10]):
            has_non_root_user = any(
                ln.strip().upper().startswith("USER ") and ln.strip().split()[1].lower() not in {"root", "0"}
                for ln in lines
                if len(ln.strip().split()) >= 2
            )
            if not has_non_root_user and lines:
                issues.append({
                    "rule_id": "dockerfile_runs_as_root",
                    "severity": "medium",
                    "title": f"Dockerfile '{name}' runs without a non-root USER directive",
                    "file": name,
                    "line": 1,
                    "detail": "Add a dedicated non-root USER instruction before ENTRYPOINT/CMD.",
                    "status": "candidate",
                })

        for line_no, line in enumerate(lines, 1):
            for rule in _IAC_RULES:
                if rule["pattern"].search(line):
                    key = (name, rule["id"], line_no)
                    if key in seen or len(issues) >= 120:
                        continue
                    seen.add(key)
                    issues.append({
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "title": f"{rule['title']} ({name}:{line_no})",
                        "file": name,
                        "line": line_no,
                        "detail": rule["detail"],
                        "status": "candidate",
                    })

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in issues[:25]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.FILE,
                title=f"IaC audit: {item['rule_id']} ({item['file']}:{item['line']})",
                raw_content=f"File: {item['file']}:{item['line']}\nRule: {item['rule_id']}\nDetail: {item['detail']}",
                source_ref="offline_iac_auditor",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"][:280],
                    category="container_iac_misconfiguration",
                    severity=Severity(item["severity"]),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=item["detail"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "files_analyzed": len(files),
        "issue_count": len(issues),
        "critical_high_count": sum(1 for i in issues if i["severity"] in {"critical", "high"}),
        "issues": issues,
        "created_candidate_findings": created_findings,
        "network_used": False,
    }
