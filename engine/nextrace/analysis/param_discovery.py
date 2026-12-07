"""Passive Parameter Discovery & Risk-Bucket Classifier.

Mines query parameters, path template parameters ({id}), and HAR/OpenAPI
parameter names from workspace assets and classifies them into security review
buckets (BOLA/IDOR, SSRF, Open Redirect, Auth/Token, File/Path, Input Review).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence
from urllib.parse import parse_qs, urlsplit

from nextrace.domain.models import Asset

_PATH_PARAM_RE = re.compile(r"\{([A-Za-z0-9_.-]+)\}")

_RISK_BUCKETS: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    ("bola_idor", "Verify object-level authorization (BOLA / IDOR) in Auth Replay Lab", 90, re.compile(r"^(?:id|.*_id|.*id|uid|uuid|account|user|order|invoice|org|tenant|project|doc|record)$", re.I)),
    ("ssrf", "Review URL/host parameter for SSRF egress & DNS-pinning controls (CWE-918)", 85, re.compile(r"^(?:url|uri|target|dest|destination|webhook|callback|callback_url|proxy|fetch|feed|endpoint|image_url|pdf_url|import_url|host)$", re.I)),
    ("open_redirect", "Check redirect allowlisting against Open Redirect (CWE-601)", 75, re.compile(r"^(?:next|redirect|redirect_url|redirect_uri|return|return_to|returnurl|continue|goto|out|r)$", re.I)),
    ("file_path", "Review file/path parameter for Path Traversal & download authorization (CWE-22)", 80, re.compile(r"^(?:file|filename|path|filepath|dir|folder|template|include|doc|export|download|upload)$", re.I)),
    ("auth_privilege", "Check mass-assignment & privilege/role boundary enforcement (CWE-915)", 85, re.compile(r"^(?:role|roles|admin|is_admin|permission|scope|token|api_key|key|secret|password|email|plan|price|discount|amount|balance)$", re.I)),
    ("input_review", "Review server-side validation, parameterized queries & output encoding (CWE-79/89)", 60, re.compile(r"^(?:q|query|search|filter|sort|order_by|sql|where|cmd|exec|name|title|comment|body|html|message)$", re.I)),
)


def classify_parameter(name: str) -> tuple[str, str, int]:
    clean = name.strip()
    for bucket, guidance, priority, pattern in _RISK_BUCKETS:
        if pattern.match(clean):
            return bucket, guidance, priority
    return "general", "Review input validation and schema constraints.", 30


def discover_parameters_from_assets(
    assets: Sequence[Asset],
    extra_urls: Sequence[str] = (),
) -> Dict[str, Any]:
    """Extracts and classifies all unique parameters from program assets and URLs."""
    param_map: Dict[str, Dict[str, Any]] = {}

    def record(param_name: str, source_url: str, location: str) -> None:
        clean = param_name.strip()
        if not clean or len(clean) > 80:
            return
        bucket, guidance, priority = classify_parameter(clean)
        entry = param_map.setdefault(
            clean.lower(),
            {
                "name": clean,
                "risk_bucket": bucket,
                "priority": priority,
                "review_guidance": guidance,
                "locations": set(),
                "sample_urls": [],
                "occurrences": 0,
            },
        )
        entry["occurrences"] += 1
        entry["locations"].add(location)
        if source_url not in entry["sample_urls"] and len(entry["sample_urls"]) < 5:
            entry["sample_urls"].append(source_url)

    all_urls: List[str] = [a.canonical_value for a in assets if a.canonical_value] + list(extra_urls)
    for raw_url in all_urls:
        parsed = urlsplit(raw_url)
        for qk in parse_qs(parsed.query, keep_blank_values=True):
            record(qk, raw_url, "query")
        for pm in _PATH_PARAM_RE.findall(parsed.path or raw_url):
            record(pm, raw_url, "path")

    items = [
        {
            "name": v["name"],
            "risk_bucket": v["risk_bucket"],
            "priority": v["priority"],
            "review_guidance": v["review_guidance"],
            "locations": sorted(v["locations"]),
            "sample_urls": v["sample_urls"],
            "occurrences": v["occurrences"],
        }
        for v in param_map.values()
    ]
    items.sort(key=lambda x: (-x["priority"], -x["occurrences"], x["name"].lower()))

    by_bucket: Dict[str, int] = {}
    for it in items:
        by_bucket[it["risk_bucket"]] = by_bucket.get(it["risk_bucket"], 0) + 1

    return {
        "urls_inspected": len(all_urls),
        "unique_parameters": len(items),
        "high_priority_count": sum(1 for it in items if it["priority"] >= 75),
        "by_bucket": by_bucket,
        "parameters": items[:200],
    }
