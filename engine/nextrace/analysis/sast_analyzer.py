"""Multi-Language Offline SAST (Static Application Security Testing) Analyzer.

Inspects user-selected local source files (.py, .js, .ts, .tsx, .php, .java,
.go, .rb) offline for high-severity vulnerability sinks and insecure coding
patterns with CWE mappings, line numbers, and redacted evidence.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

MAX_SAST_FILES = 30
MAX_SAST_TOTAL_BYTES = 5 * 1024 * 1024

_SAST_RULES: tuple[Dict[str, Any], ...] = (
    {
        "id": "sqli_dynamic_query",
        "cwe": "CWE-89",
        "category": "sql_injection",
        "severity": "critical",
        "title": "Potential SQL Injection via dynamic query construction",
        "pattern": re.compile(
            r"""(?:execute|executemany|raw|query|mysqli_query|db\.query)\s*\(\s*(?:f['"]|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*(?:\+|%|\.format)|`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{)""",
            re.IGNORECASE,
        ),
        "remediation": "Use parameterized queries / prepared statements instead of string interpolation.",
    },
    {
        "id": "cmdi_shell_exec",
        "cwe": "CWE-78",
        "category": "command_injection",
        "severity": "critical",
        "title": "Potential OS Command Injection sink",
        "pattern": re.compile(
            r"""(?:\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\(|\bchild_process\.exec\s*\(|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bshell_exec\s*\(|\bpassthru\s*\()"""
        ),
        "remediation": "Avoid shell=True and shell interpreters; pass argument arrays with strict allowlist validation.",
    },
    {
        "id": "unsafe_deserialization",
        "cwe": "CWE-502",
        "category": "insecure_deserialization",
        "severity": "critical",
        "title": "Unsafe Deserialization sink detected",
        "pattern": re.compile(
            r"""(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(|\bObjectInputStream\b|\bmarshal\.loads\s*\()"""
        ),
        "remediation": "Use safe data formats (JSON, yaml.safe_load) and avoid deserializing untrusted binary objects.",
    },
    {
        "id": "ssti_template_render",
        "cwe": "CWE-1336",
        "category": "ssti",
        "severity": "high",
        "title": "Potential Server-Side Template Injection (SSTI) sink",
        "pattern": re.compile(
            r"""(?:\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bejs\.render\s*\(|\bpug\.render\s*\()"""
        ),
        "remediation": "Render static template files with bound context variables rather than compiling dynamic template strings.",
    },
    {
        "id": "xss_dom_sink",
        "cwe": "CWE-79",
        "category": "xss",
        "severity": "high",
        "title": "Potential DOM / Client-Side XSS sink",
        "pattern": re.compile(
            r"""(?:\bdangerouslySetInnerHTML\b|\.\s*innerHTML\s*=|\bdocument\.write\s*\(|\bv-html\b|\beval\s*\(|\bnew\s+Function\s*\()"""
        ),
        "remediation": "Use safe text rendering APIs or strict HTML sanitization (e.g. DOMPurify) with a strong CSP.",
    },
    {
        "id": "tls_verification_disabled",
        "cwe": "CWE-295",
        "category": "cryptographic_tls",
        "severity": "high",
        "title": "TLS certificate verification explicitly disabled",
        "pattern": re.compile(
            r"""(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bInsecureSkipVerify\s*:\s*true\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)"""
        ),
        "remediation": "Enable TLS certificate verification in all production HTTP/TLS clients.",
    },
    {
        "id": "weak_hash_or_crypto",
        "cwe": "CWE-327",
        "category": "weak_cryptography",
        "severity": "medium",
        "title": "Weak cryptographic hash/cipher usage (MD5/SHA1/ECB)",
        "pattern": re.compile(
            r"""(?:\bhashlib\.(?:md5|sha1)\s*\(|\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]|\bAES\.MODE_ECB\b|\bDES\b)"""
        ),
        "remediation": "Use Argon2/bcrypt/scrypt for passwords and SHA-256+/AES-GCM for general integrity/encryption.",
    },
    {
        "id": "path_traversal_sink",
        "cwe": "CWE-22",
        "category": "path_traversal",
        "severity": "high",
        "title": "Potential Path Traversal file access sink",
        "pattern": re.compile(
            r"""(?:\bsend_file\s*\(|\bfs\.readFile(?:Sync)?\s*\([^)]*(?:req\.|params|query)|\bopen\s*\([^)]*(?:request\.|req\.|user_input))"""
        ),
        "remediation": "Canonicalize file paths with resolve() and enforce is_relative_to(allowed_base_dir).",
    },
)


def analyze_source_sast(
    files: Sequence[Dict[str, str]],
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    if not isinstance(files, (list, tuple)) or not 1 <= len(files) <= MAX_SAST_FILES:
        raise ValueError(f"files must contain between 1 and {MAX_SAST_FILES} source files")

    redactor = RedactionEngine()
    total_bytes = 0
    findings_out: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("Each file entry must contain 'name' and 'content'")
        name = str(entry.get("name") or "source.txt").strip()[:140]
        content = entry.get("content")
        if not isinstance(content, str):
            raise ValueError(f"File '{name}' content must be text")
        total_bytes += len(content.encode("utf-8"))
        if total_bytes > MAX_SAST_TOTAL_BYTES:
            raise ValueError(f"Total SAST payload exceeds {MAX_SAST_TOTAL_BYTES} bytes")

        for line_no, line in enumerate(content.splitlines(), 1):
            if len(line) > 2000:
                continue
            for rule in _SAST_RULES:
                if rule["pattern"].search(line):
                    key = (name, rule["id"], line_no)
                    if key in seen or len(findings_out) >= 150:
                        continue
                    seen.add(key)
                    findings_out.append({
                        "rule_id": rule["id"],
                        "cwe": rule["cwe"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "title": f"{rule['title']} in {name}:{line_no}",
                        "file": name,
                        "line": line_no,
                        "snippet_redacted": redactor.redact_text(line.strip())[:240],
                        "remediation": rule["remediation"],
                        "status": "candidate",
                    })

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in findings_out[:30]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.FILE,
                title=f"SAST {item['cwe']}: {item['file']}:{item['line']}",
                raw_content=(
                    f"File: {item['file']}:{item['line']}\nRule: {item['rule_id']} ({item['cwe']})\n"
                    f"Code excerpt: {item['snippet_redacted']}\nRemediation: {item['remediation']}"
                ),
                source_ref="offline_sast_analyzer",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"][:280],
                    category=item["category"],
                    severity=Severity(item["severity"]),
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=f"{item['cwe']} static sink matched at {item['file']}:{item['line']}. Verify whether untrusted input reaches this sink.",
                    remediation_md=item["remediation"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "files_analyzed": len(files),
        "issue_count": len(findings_out),
        "critical_high_count": sum(1 for i in findings_out if i["severity"] in {"critical", "high"}),
        "issues": findings_out,
        "created_candidate_findings": created_findings,
        "network_used": False,
        "notice": "Offline static analysis candidates only; confirm dataflow reachability manually.",
    }
