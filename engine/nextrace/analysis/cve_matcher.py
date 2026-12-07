"""Offline CVE / SBOM / CISA KEV Matcher.

Correlates fingerprinted technologies and imported dependency manifests
(package.json, requirements.txt, CycloneDX SBOM) against a local curated
advisory catalog plus optional user-imported OSV/KEV JSON snapshots.
All matches are returned as hypotheses requiring manual verification.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from nextrace.domain.enums import AssetType
from nextrace.domain.models import Asset

# Curated starter local advisory catalog (offline, no network calls).
LOCAL_CVE_CATALOG: tuple[Dict[str, Any], ...] = (
    {"cve": "CVE-2025-29927", "package": "next", "aliases": ["next.js"], "fixed": "15.2.3", "severity": "critical", "kev": True, "summary": "Next.js middleware authorization bypass via x-middleware-subrequest header."},
    {"cve": "CVE-2024-34351", "package": "next", "aliases": ["next.js"], "fixed": "14.1.1", "severity": "high", "kev": False, "summary": "Next.js Server-Side Request Forgery in Server Actions."},
    {"cve": "CVE-2024-29041", "package": "express", "aliases": [], "fixed": "4.19.2", "severity": "medium", "kev": False, "summary": "Express open redirect via malformed URL in res.location/res.redirect."},
    {"cve": "CVE-2021-23337", "package": "lodash", "aliases": [], "fixed": "4.17.21", "severity": "high", "kev": False, "summary": "Lodash command injection via template function."},
    {"cve": "CVE-2023-45857", "package": "axios", "aliases": [], "fixed": "1.6.0", "severity": "medium", "kev": False, "summary": "Axios accidental XSRF-TOKEN exposure to third-party hosts."},
    {"cve": "CVE-2020-11022", "package": "jquery", "aliases": [], "fixed": "3.5.0", "severity": "medium", "kev": False, "summary": "jQuery XSS via untrusted HTML passed to DOM manipulation methods."},
    {"cve": "CVE-2024-45231", "package": "django", "aliases": [], "fixed": "5.0.9", "severity": "medium", "kev": False, "summary": "Django password reset email enumeration/information disclosure."},
    {"cve": "CVE-2023-30861", "package": "flask", "aliases": [], "fixed": "2.3.2", "severity": "high", "kev": False, "summary": "Flask session cookie disclosure via missing Vary: Cookie header."},
    {"cve": "CVE-2022-22965", "package": "spring-boot", "aliases": ["spring-beans", "spring-webmvc"], "fixed": "2.6.6", "severity": "critical", "kev": True, "summary": "Spring4Shell remote code execution via data binding on JDK9+."},
    {"cve": "CVE-2021-44228", "package": "log4j-core", "aliases": ["log4j"], "fixed": "2.17.1", "severity": "critical", "kev": True, "summary": "Apache Log4j2 JNDI lookup remote code execution."},
    {"cve": "CVE-2021-41773", "package": "apache", "aliases": ["httpd"], "fixed": "2.4.51", "severity": "critical", "kev": True, "summary": "Apache HTTP Server path traversal and file disclosure."},
    {"cve": "CVE-2021-23017", "package": "nginx", "aliases": [], "fixed": "1.20.1", "severity": "high", "kev": False, "summary": "Nginx DNS resolver off-by-one heap write vulnerability."},
)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _parse_version_tuple(raw: str) -> Optional[Tuple[int, ...]]:
    cleaned = re.sub(r"^[~^=<>!\sv]+", "", str(raw or "").strip())
    match = re.match(r"(\d+(?:\.\d+){0,3})", cleaned)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _version_lt(current: str, fixed: str) -> bool:
    cur_t = _parse_version_tuple(current)
    fix_t = _parse_version_tuple(fixed)
    if cur_t is None or fix_t is None:
        return False
    max_len = max(len(cur_t), len(fix_t))
    cur_pad = cur_t + (0,) * (max_len - len(cur_t))
    fix_pad = fix_t + (0,) * (max_len - len(fix_t))
    return cur_pad < fix_pad


def extract_components_from_manifest(manifest_type: str, content: str) -> List[Dict[str, str]]:
    kind = manifest_type.strip().lower()
    components: List[Dict[str, str]] = []
    if kind == "package_json":
        doc = json.loads(content)
        if not isinstance(doc, dict):
            raise ValueError("package.json must be a JSON object")
        for section in ("dependencies", "devDependencies"):
            deps = doc.get(section)
            if isinstance(deps, dict):
                for name, ver in deps.items():
                    components.append({"name": str(name).strip().lower(), "version": str(ver).strip(), "source": f"package.json:{section}"})
    elif kind == "requirements_txt":
        for line in content.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9._-]*)", clean)
            if m:
                components.append({"name": m.group(1).lower(), "version": m.group(2), "source": "requirements.txt"})
    elif kind == "sbom_json":
        doc = json.loads(content)
        if not isinstance(doc, dict):
            raise ValueError("SBOM JSON must be a JSON object")
        for comp in doc.get("components", []) or []:
            if isinstance(comp, dict) and comp.get("name") and comp.get("version"):
                components.append({"name": str(comp["name"]).strip().lower(), "version": str(comp["version"]).strip(), "source": "sbom"})
    else:
        raise ValueError("manifest_type must be package_json, requirements_txt, or sbom_json")
    return components


def match_local_cves(
    assets: Sequence[Asset] = (),
    manifest_type: Optional[str] = None,
    manifest_content: Optional[str] = None,
    custom_advisories: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    components: List[Dict[str, str]] = []

    for asset in assets:
        if asset.asset_type == AssetType.TECHNOLOGY and "@" in asset.display_value:
            name, ver = asset.display_value.split("@", 1)
            components.append({"name": name.strip().lower(), "version": ver.strip(), "source": "fingerprinted_asset"})

    if manifest_type and manifest_content:
        components.extend(extract_components_from_manifest(manifest_type, manifest_content))

    catalog: List[Dict[str, Any]] = list(LOCAL_CVE_CATALOG)
    if custom_advisories:
        for entry in custom_advisories[:500]:
            if isinstance(entry, dict) and entry.get("cve") and entry.get("package") and entry.get("fixed"):
                catalog.append({
                    "cve": str(entry["cve"]),
                    "package": str(entry["package"]).lower(),
                    "aliases": [str(a).lower() for a in (entry.get("aliases") or [])],
                    "fixed": str(entry["fixed"]),
                    "severity": str(entry.get("severity") or "medium").lower(),
                    "kev": bool(entry.get("kev", False)),
                    "summary": str(entry.get("summary") or "Imported custom advisory"),
                })

    hypotheses: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for comp in components:
        cname = comp["name"]
        cver = comp["version"]
        for adv in catalog:
            names = {adv["package"], *(adv.get("aliases") or [])}
            if cname in names and _version_lt(cver, adv["fixed"]):
                key = (adv["cve"], cname, cver)
                if key in seen:
                    continue
                seen.add(key)
                hypotheses.append({
                    "cve": adv["cve"],
                    "package": cname,
                    "detected_version": cver,
                    "fixed_version": adv["fixed"],
                    "severity": adv["severity"],
                    "cisa_kev": bool(adv["kev"]),
                    "source": comp["source"],
                    "summary": adv["summary"],
                    "status": "hypothesis_requires_verification",
                })

    hypotheses.sort(key=lambda h: (not h["cisa_kev"], -_SEVERITY_RANK.get(h["severity"], 0), h["cve"]))
    return {
        "components_evaluated": len(components),
        "catalog_size": len(catalog),
        "match_count": len(hypotheses),
        "kev_count": sum(1 for h in hypotheses if h["cisa_kev"]),
        "hypotheses": hypotheses,
        "network_used": False,
        "notice": "Local version correlation only. Confirm exact deployed version and exploitability manually before reporting.",
    }
