"""Offline JavaScript & source-map analyzer.

Extracts hidden API routes, GraphQL operations, WebSocket endpoints,
sourceMappingURL references, and redacted secret/config candidates from
user-supplied local JS/JSON/HTML files without any network requests.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence

from nextrace.domain.enums import AssetType, Confidence, EvidenceType, FindingStatus, ScopeStatus, Severity
from nextrace.domain.models import Asset, AssetObservation, Finding
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AssetRepository, EvidenceRepository, FindingRepository

MAX_JS_FILES = 20
MAX_JS_TOTAL_BYTES = 4 * 1024 * 1024  # 4 MiB total inline payload

_API_ROUTE_RE = re.compile(r"""['"`](/(?:api|v\d+|graphql|internal|admin|auth|oauth)[a-zA-Z0-9_./:{}-]{1,140})['"`]""")
_WS_URL_RE = re.compile(r"""['"`](wss?://[a-zA-Z0-9._:-]+(?:/[a-zA-Z0-9_./?=&%-]*)?)['"`]""")
_GQL_OP_RE = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,64})\b""")
_SOURCEMAP_RE = re.compile(r"""[#@]\s*sourceMappingURL=([^\s'"*]+)""")
_INTERNAL_HOST_RE = re.compile(r"""https?://([a-zA-Z0-9.-]*(?:staging|internal|dev|preprod|corp|local|intranet)[a-zA-Z0-9.-]*\.[a-zA-Z]{2,})""", re.IGNORECASE)

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("google_api_key", "high", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("private_key_header", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("jwt_hardcoded", "medium", re.compile(r"""['"`](eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})['"`]""")),
    ("hardcoded_secret_assignment", "medium", re.compile(
        r"""\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key)\b\s*[:=]\s*['"`]([A-Za-z0-9_./+=-]{12,120})['"`]""",
        re.IGNORECASE,
    )),
    ("debug_flag_enabled", "low", re.compile(r"""\b(?:DEBUG|ENABLE_DEBUG|__DEV__|ALLOW_ADMIN_BYPASS)\b\s*[:=]\s*true\b""")),
)


def _mask_secret_preview(value: str) -> str:
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:4]}...[REDACTED]...{value[-2:]}"


def analyze_js_bundles(
    files: Sequence[Dict[str, str]],
    program_id: Optional[str] = None,
    asset_repo: Optional[AssetRepository] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    persist_assets: bool = False,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    if not isinstance(files, (list, tuple)) or not 1 <= len(files) <= MAX_JS_FILES:
        raise ValueError(f"files must contain between 1 and {MAX_JS_FILES} local files")

    redactor = RedactionEngine()
    total_bytes = 0
    endpoints: set[str] = set()
    websockets: set[str] = set()
    graphql_ops: set[str] = set()
    sourcemaps: List[Dict[str, str]] = []
    internal_hosts: set[str] = set()
    secret_candidates: List[Dict[str, Any]] = []
    seen_secrets: set[tuple[str, str, int]] = set()

    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("Each file entry must be an object with 'name' and 'content'")
        name = str(entry.get("name") or "bundle.js").strip()[:120]
        content = entry.get("content")
        if not isinstance(content, str):
            raise ValueError(f"File '{name}' content must be text")
        size = len(content.encode("utf-8"))
        total_bytes += size
        if total_bytes > MAX_JS_TOTAL_BYTES:
            raise ValueError(f"Total JS input exceeds {MAX_JS_TOTAL_BYTES} bytes")

        # Handle JSON source maps (.map) directly if supplied
        if name.endswith(".map") or ('"sources"' in content[:2000] and '"mappings"' in content[:4000]):
            try:
                parsed_map = json.loads(content)
                if isinstance(parsed_map, dict) and isinstance(parsed_map.get("sources"), list):
                    for src in parsed_map["sources"][:100]:
                        if isinstance(src, str):
                            sourcemaps.append({"file": name, "reference": src[:200]})
                    # Also scan embedded sourcesContent if present
                    for sc in parsed_map.get("sourcesContent", []) or []:
                        if isinstance(sc, str):
                            content = content + "\n" + sc[:500_000]
            except json.JSONDecodeError:
                pass

        for match in _API_ROUTE_RE.findall(content):
            if len(endpoints) < 300:
                endpoints.add(match)
        for match in _WS_URL_RE.findall(content):
            if len(websockets) < 100:
                websockets.add(redactor.redact_url(match))
        for op_type, op_name in _GQL_OP_RE.findall(content):
            if len(graphql_ops) < 150:
                graphql_ops.add(f"{op_type} {op_name}")
        for ref in _SOURCEMAP_RE.findall(content):
            sourcemaps.append({"file": name, "reference": ref[:200]})
        for host in _INTERNAL_HOST_RE.findall(content):
            internal_hosts.add(host.lower())

        lines = content.splitlines()
        for line_no, line in enumerate(lines, 1):
            for kind, severity, pattern in _SECRET_PATTERNS:
                for m in pattern.finditer(line):
                    key = (name, kind, line_no)
                    if key in seen_secrets:
                        continue
                    seen_secrets.add(key)
                    raw_match = m.group(1) if m.lastindex else m.group(0)
                    secret_candidates.append({
                        "file": name,
                        "line": line_no,
                        "kind": kind,
                        "severity": severity,
                        "preview_redacted": _mask_secret_preview(raw_match),
                        "status": "candidate",
                    })
                    if len(secret_candidates) >= 100:
                        break

    persisted_assets = 0
    created_findings = 0
    if persist_assets and program_id and asset_repo is not None:
        for route in sorted(endpoints):
            saved = asset_repo.upsert(
                Asset(
                    program_id=program_id,
                    asset_type=AssetType.ENDPOINT,
                    canonical_value=f"JS {route}",
                    display_value=f"[JS] {route}",
                    scope_status=ScopeStatus.UNKNOWN,
                    importance=2,
                )
            )
            asset_repo.add_observation(
                AssetObservation(
                    asset_id=saved.id,
                    source_type="import",
                    source_name="js_offline_analyzer",
                    summary_json={"collector_name": "JSAnalyzer", "route": route},
                )
            )
            persisted_assets += 1

    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for cand in secret_candidates[:25]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.LOG_SNIPPET,
                title=f"JS candidate: {cand['kind']} in {cand['file']}:{cand['line']}",
                raw_content=(
                    f"File: {cand['file']}\nLine: {cand['line']}\nPattern: {cand['kind']}\n"
                    f"Redacted match preview: {cand['preview_redacted']}\n"
                    "Note: Extracted offline; verify whether this value is a real active credential."
                ),
                source_ref="js_offline_analyzer",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=f"Potential {cand['kind']} in {cand['file']} (line {cand['line']})",
                    category="secret_exposure",
                    severity=Severity(cand["severity"]),
                    confidence=Confidence.LOW,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact="Static JavaScript bundle matched a sensitive pattern; requires manual verification.",
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "files_analyzed": len(files),
        "endpoints": sorted(endpoints),
        "websockets": sorted(websockets),
        "graphql_operations": sorted(graphql_ops),
        "sourcemaps": sourcemaps[:100],
        "internal_hosts": sorted(internal_hosts),
        "secret_candidates": secret_candidates,
        "persisted_assets": persisted_assets,
        "created_candidate_findings": created_findings,
        "network_used": False,
        "notice": "All JS/source-map results are offline review candidates, not confirmed vulnerabilities.",
    }
