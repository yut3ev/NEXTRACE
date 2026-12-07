"""Offline CVE / SBOM / CISA KEV Matcher.

Correlates fingerprinted technologies and imported dependency manifests
(package.json, requirements.txt, CycloneDX SBOM) against a local curated
advisory catalog plus optional user-imported OSV/KEV JSON snapshots.
All matches are returned as hypotheses requiring manual verification.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import httpx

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


def _default_post_json(url: str, body: Dict[str, Any], timeout: float = 12.0) -> tuple[int, str]:
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        resp = client.post(url, json=body, headers={"User-Agent": "NEXTRACE-VulnIntel/0.1.1"})
        return resp.status_code, resp.content[:2 * 1024 * 1024].decode("utf-8", errors="replace")


def _default_get_text(url: str, timeout: float = 12.0) -> tuple[int, str]:
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        resp = client.get(url, headers={"User-Agent": "NEXTRACE-VulnIntel/0.1.1"})
        return resp.status_code, resp.content[:6 * 1024 * 1024].decode("utf-8", errors="replace")


def _ecosystem_for_source(source: str, pkg_name: str) -> str:
    if "package.json" in source or pkg_name in {"next", "next.js", "express", "lodash", "axios", "jquery", "react", "vue"}:
        return "npm"
    if "requirements.txt" in source or pkg_name in {"django", "flask", "fastapi", "werkzeug", "requests", "pydantic"}:
        return "PyPI"
    if pkg_name in {"spring-boot", "spring-beans", "log4j-core"}:
        return "Maven"
    return ""


def query_live_osv_and_kev(
    assets: Sequence[Asset] = (),
    manifest_type: Optional[str] = None,
    manifest_content: Optional[str] = None,
    *,
    http_post: Optional[Callable[[str, Dict[str, Any], float], tuple[int, str]]] = None,
    http_get: Optional[Callable[[str, float], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Queries official OSV.dev batch API + CISA KEV feed for real vulnerability matches.

    No API key required. Only queries official vulnerability metadata feeds
    (never contacts target systems).
    """
    post_fn = http_post or _default_post_json
    get_fn = http_get or _default_get_text

    local_result = match_local_cves(assets=assets, manifest_type=manifest_type, manifest_content=manifest_content)
    components: List[Dict[str, str]] = []
    for asset in assets:
        if asset.asset_type == AssetType.TECHNOLOGY and "@" in asset.display_value:
            name, ver = asset.display_value.split("@", 1)
            components.append({"name": name.strip().lower(), "version": ver.strip(), "source": "fingerprinted_asset"})
    if manifest_type and manifest_content:
        components.extend(extract_components_from_manifest(manifest_type, manifest_content))

    # Fetch CISA KEV CVE ID set (best-effort)
    kev_ids: set[str] = set()
    kev_synced = False
    try:
        k_status, k_body = get_fn("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 12.0)
        if k_status == 200:
            k_doc = json.loads(k_body)
            for item in (k_doc.get("vulnerabilities", []) if isinstance(k_doc, dict) else []):
                if isinstance(item, dict) and item.get("cveID"):
                    kev_ids.add(str(item["cveID"]).upper())
            kev_synced = True
    except Exception:
        pass

    # Query OSV.dev batch endpoint
    queries = []
    queried_components = []
    for comp in components[:50]:
        ver_tuple = _parse_version_tuple(comp["version"])
        if not ver_tuple:
            continue
        clean_ver = ".".join(str(x) for x in ver_tuple)
        pkg = "next" if comp["name"] == "next.js" else comp["name"]
        eco = _ecosystem_for_source(comp["source"], comp["name"])
        q: Dict[str, Any] = {"package": {"name": pkg}, "version": clean_ver}
        if eco:
            q["package"]["ecosystem"] = eco
        queries.append(q)
        queried_components.append((comp, clean_ver))

    merged: List[Dict[str, Any]] = list(local_result["hypotheses"])
    seen: set[tuple[str, str]] = {(h["cve"], h["package"]) for h in merged}
    osv_synced = False

    if queries:
        try:
            o_status, o_body = post_fn("https://api.osv.dev/v1/querybatch", {"queries": queries}, 12.0)
            if o_status == 200:
                osv_synced = True
                o_doc = json.loads(o_body)
                for (comp, clean_ver), res_item in zip(queried_components, o_doc.get("results", []) or []):
                    for vuln in (res_item.get("vulns", []) if isinstance(res_item, dict) else [])[:15]:
                        vid = str(vuln.get("id") or "")
                        aliases = [str(a).upper() for a in (vuln.get("aliases") or []) if isinstance(a, str)]
                        cve_id = next((a for a in aliases if a.startswith("CVE-")), vid)
                        if not cve_id or (cve_id, comp["name"]) in seen:
                            continue
                        seen.add((cve_id, comp["name"]))
                        is_kev = (cve_id.upper() in kev_ids) or any(a in kev_ids for a in aliases)
                        merged.append({
                            "cve": cve_id,
                            "package": comp["name"],
                            "detected_version": clean_ver,
                            "fixed_version": "check advisory",
                            "severity": "critical" if is_kev else "high",
                            "cisa_kev": is_kev,
                            "source": f"osv.dev ({comp['source']})",
                            "summary": str(vuln.get("summary") or f"OSV advisory {vid}")[:240],
                            "status": "hypothesis_requires_verification",
                        })
        except Exception:
            pass

    # Upgrade local matches if present in live CISA KEV
    for h in merged:
        if h["cve"].upper() in kev_ids:
            h["cisa_kev"] = True

    merged.sort(key=lambda h: (not h["cisa_kev"], -_SEVERITY_RANK.get(h["severity"], 0), h["cve"]))
    return {
        "components_evaluated": len(components),
        "catalog_size": local_result["catalog_size"] + len(kev_ids),
        "match_count": len(merged),
        "kev_count": sum(1 for h in merged if h["cisa_kev"]),
        "osv_synced": osv_synced,
        "kev_synced": kev_synced,
        "hypotheses": merged[:100],
        "network_used": True,
        "notice": "Combined local catalog + OSV.dev + CISA KEV correlation. Verify exact deployed version and exploitability manually.",
    }
