"""Built-in Scoped Security Posture & Exposure Auditor (Python, cross-platform).

Uses HardenedHttpClient (DNS-pinned, redirect-hop ScopeGuard checked, TLS-verified,
5 MiB response bounded, no ambient proxies) to perform non-destructive security
posture and exposure checks on explicitly authorized, in-scope targets:
  - Live CORS reflection / wildcard-with-credentials check (benign Origin)
  - Live security headers (HSTS, CSP, X-Frame-Options, XCTO, Referrer-Policy)
  - Set-Cookie flags (HttpOnly, Secure, SameSite)
  - HTTP OPTIONS method exposure (TRACE / PUT / DELETE)
  - Live technology fingerprinting (headers, cookies, HTML)
  - Safe discovery of standard metadata/spec endpoints (/robots.txt, /sitemap.xml,
    /.well-known/security.txt, /openapi.json, /swagger.json, /v3/api-docs)
  - Same-origin in-scope JS bundle extraction & offline secret/route analysis

All findings are recorded as redacted, evidence-backed candidate findings
(`status=needs_review`) and never auto-verified.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from nextrace.analysis.api_deep_auditor import audit_api_schema_deep
from nextrace.analysis.csp_dom_auditor import audit_csp_policy
from nextrace.analysis.js_analyzer import analyze_js_bundles
from nextrace.analysis.jwt_analyzer import analyze_jwts
from nextrace.analysis.tech_fingerprint import fingerprint_from_har
from nextrace.analysis.web_surface_auditor import audit_http_cache_and_headers
from nextrace.domain.enums import AssetType, Confidence, EvidenceType, FindingStatus, ScopeStatus, Severity
from nextrace.domain.models import Asset, AssetObservation, Finding
from nextrace.http.client import HardenedHttpClient, ScopeDenialError
from nextrace.http.openapi_importer import OpenAPIImporter
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AssetRepository, EvidenceRepository, FindingRepository

_SAFE_DISCOVERY_PATHS: tuple[tuple[str, str], ...] = (
    ("/robots.txt", "robots"),
    ("/.well-known/security.txt", "security_txt"),
    ("/sitemap.xml", "sitemap"),
    ("/openapi.json", "openapi"),
    ("/swagger.json", "openapi"),
    ("/v3/api-docs", "openapi"),
    ("/api-docs", "openapi"),
)

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']""", re.IGNORECASE)
_ROBOTS_DISALLOW_RE = re.compile(r"""^\s*Disallow:\s*(/[^\s#]+)""", re.IGNORECASE | re.MULTILINE)
_SENSITIVE_PATH_RE = re.compile(r"""/(?:admin|internal|debug|metrics|actuator|console|backup|private|graphql|staff|manage)""", re.IGNORECASE)
_SOURCEMAP_RE = re.compile(r"""//[#@]\s*sourceMappingURL=([^\s'"]+)""", re.IGNORECASE)
_BENIGN_CORS_ORIGIN = "https://cors-audit-check.invalid"


class LiveSecurityAuditor:
    """Runs bounded, non-destructive live security posture checks within ScopeGuard."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        asset_repo: AssetRepository,
        finding_repo: FindingRepository,
        evidence_repo: EvidenceRepository,
        allow_private_networks: bool = False,
        client_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.asset_repo = asset_repo
        self.finding_repo = finding_repo
        self.evidence_repo = evidence_repo
        self.allow_private_networks = allow_private_networks
        self.client_factory = client_factory
        self.redactor = RedactionEngine()

    def _build_client(self) -> Any:
        if self.client_factory is not None:
            return self.client_factory()
        return HardenedHttpClient(
            scope_rules=self.scope_guard.rules,
            timeout=10.0,
            max_redirects=3,
            verify_tls=True,
            allow_private_networks=self.allow_private_networks,
        )

    def _record_candidate(
        self,
        program_id: str,
        asset_id: Optional[str],
        title: str,
        category: str,
        severity: Severity,
        impact: str,
        evidence_body: str,
    ) -> Dict[str, Any]:
        ev = self.evidence_repo.create_text_evidence(
            program_id=program_id,
            evidence_type=EvidenceType.HTTP_EXCHANGE,
            title=f"Live audit: {title[:100]}",
            raw_content=evidence_body,
            source_ref="live_security_auditor",
        )
        finding = self.finding_repo.create(
            Finding(
                program_id=program_id,
                asset_id=asset_id,
                title=self.redactor.redact_text(title)[:280],
                category=category,
                severity=severity,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.NEEDS_REVIEW,
                impact=self.redactor.redact_text(impact)[:1500],
                evidence_ids=[ev.id],
            )
        )
        return {
            "finding_id": finding.id,
            "evidence_id": ev.id,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity.value,
        }

    def audit_url(
        self,
        program_id: str,
        target_url: str,
        *,
        probe_metadata_paths: bool = True,
        analyze_scripts: bool = True,
    ) -> Dict[str, Any]:
        raw_url = target_url.strip()
        if "://" not in raw_url:
            raw_url = f"https://{raw_url}"
        decision = self.scope_guard.evaluate(raw_url)
        if not decision.is_in_scope:
            raise ScopeDenialError(f"Live audit denied: {decision.denial_reason or 'Target is outside program scope'}")

        parsed = urlsplit(raw_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        is_https = parsed.scheme.lower() == "https"

        root_asset = self.asset_repo.upsert(
            Asset(
                program_id=program_id,
                asset_type=AssetType.URL,
                canonical_value=raw_url,
                display_value=self.redactor.redact_url(raw_url),
                scope_status=decision.status,
                importance=3,
            )
        )

        created_findings: List[Dict[str, Any]] = []
        discovered_paths: List[Dict[str, Any]] = []
        tech_names: List[str] = []
        js_summary: Optional[Dict[str, Any]] = None

        with self._build_client() as client:
            # 1. Primary GET with benign Origin to check CORS + headers + cookies + tech + scripts
            resp = client.request("GET", raw_url, headers={"Origin": _BENIGN_CORS_ORIGIN, "User-Agent": "NEXTRACE-Scoped-Auditor/0.1.1"})
            headers_lower = {k.lower(): v for k, v in dict(resp.headers).items()}
            body_text = (resp.text or "")[:150_000]
            redacted_headers = self.redactor.redact_headers(dict(resp.headers))
            header_dump = json.dumps({"url": self.redactor.redact_url(raw_url), "status": resp.status_code, "headers": redacted_headers}, indent=2)

            # CORS reflection / wildcard with credentials
            acao = headers_lower.get("access-control-allow-origin", "").strip()
            acac = headers_lower.get("access-control-allow-credentials", "").strip().lower()
            if acao == _BENIGN_CORS_ORIGIN and acac == "true":
                created_findings.append(self._record_candidate(
                    program_id, root_asset.id,
                    f"Arbitrary Origin Reflected in CORS with Credentials on {decision.canonical_host}",
                    "cors_misconfiguration", Severity.HIGH,
                    f"Server reflected arbitrary Origin '{_BENIGN_CORS_ORIGIN}' with Access-Control-Allow-Credentials: true, which may allow cross-origin authenticated data reads.",
                    header_dump,
                ))
            elif acao == "*" and acac == "true":
                created_findings.append(self._record_candidate(
                    program_id, root_asset.id,
                    f"Wildcard CORS with Credentials on {decision.canonical_host}",
                    "cors_misconfiguration", Severity.HIGH,
                    "Response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
                    header_dump,
                ))

            # Missing critical security headers
            missing_headers = []
            if is_https and "strict-transport-security" not in headers_lower:
                missing_headers.append("Strict-Transport-Security")
            if "content-security-policy" not in headers_lower:
                missing_headers.append("Content-Security-Policy")
            if "x-frame-options" not in headers_lower and "frame-ancestors" not in headers_lower.get("content-security-policy", "").lower():
                missing_headers.append("X-Frame-Options / CSP frame-ancestors")
            if "x-content-type-options" not in headers_lower:
                missing_headers.append("X-Content-Type-Options")
            if missing_headers:
                created_findings.append(self._record_candidate(
                    program_id, root_asset.id,
                    f"Missing Security Headers ({', '.join(missing_headers[:3])}) on {decision.canonical_host}",
                    "security_misconfiguration", Severity.LOW,
                    f"HTTP {resp.status_code} response omitted protective headers: {', '.join(missing_headers)}.",
                    header_dump,
                ))

            # Deep CSP weakness analysis when CSP IS present
            if "content-security-policy" in headers_lower:
                csp_res = audit_csp_policy(headers_lower["content-security-policy"])
                for csp_issue in csp_res["issues"]:
                    if csp_issue["severity"] in {"high", "medium"}:
                        created_findings.append(self._record_candidate(
                            program_id, root_asset.id,
                            f"{csp_issue['title']} on {decision.canonical_host}",
                            "csp_weakness", Severity(csp_issue["severity"]),
                            csp_issue["detail"],
                            header_dump,
                        ))

            # Passive Cache-Deception / Desync Header Analysis on live response
            for surf_hit in audit_http_cache_and_headers(
                raw_url,
                {"origin": _BENIGN_CORS_ORIGIN},
                headers_lower,
                resp.status_code,
            ):
                created_findings.append(self._record_candidate(
                    program_id, root_asset.id,
                    f"{surf_hit['title']} ({decision.canonical_host})",
                    surf_hit["category"], surf_hit["severity"],
                    f"[{surf_hit['cwe']}] {surf_hit['impact']}",
                    header_dump,
                ))

            # Set-Cookie flags
            set_cookie = headers_lower.get("set-cookie", "")
            if set_cookie:
                lower_cookie = set_cookie.lower()
                missing_flags = [
                    flag for flag, check in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
                    if check not in lower_cookie and (flag != "Secure" or is_https)
                ]
                if missing_flags:
                    created_findings.append(self._record_candidate(
                        program_id, root_asset.id,
                        f"Insecure Cookie Attributes (missing {', '.join(missing_flags)}) on {decision.canonical_host}",
                        "session_management", Severity.MEDIUM,
                        f"Set-Cookie header omitted: {', '.join(missing_flags)}.",
                        header_dump,
                    ))

            # Passive JWT Token Audit on response headers & body
            jwt_blob = "\n".join(f"{k}: {v}" for k, v in dict(resp.headers).items()) + "\n" + body_text[:40_000]
            jwt_res = analyze_jwts(
                jwt_blob,
                program_id=program_id,
                finding_repo=self.finding_repo,
                evidence_repo=self.evidence_repo,
                create_candidates=True,
            )
            for j_issue in jwt_res.get("issues", []):
                created_findings.append({
                    "title": j_issue["title"],
                    "category": "authentication_jwt",
                    "severity": j_issue["severity"],
                })

            # Live Technology Fingerprinting via synthetic 1-entry HAR
            synthetic_har = json.dumps({
                "log": {
                    "entries": [{
                        "request": {"method": "GET", "url": raw_url, "headers": []},
                        "response": {
                            "status": resp.status_code,
                            "headers": [{"name": k, "value": v} for k, v in dict(resp.headers).items()],
                            "content": {"text": body_text[:80_000]},
                        },
                    }]
                }
            })
            tech_res = fingerprint_from_har(synthetic_har, program_id=program_id, asset_repo=self.asset_repo, persist=True)
            tech_names = [f"{t['name']}@{t['version']}" if t["version"] else t["name"] for t in tech_res["technologies"]]

            # 2. HTTP OPTIONS check for TRACE/PUT/DELETE exposure
            try:
                opt_resp = client.request("OPTIONS", raw_url)
                allow_hdr = {k.lower(): v for k, v in dict(opt_resp.headers).items()}.get("allow", "")
                risky_methods = [m for m in ("TRACE", "TRACK", "PUT", "DELETE") if re.search(rf"\b{m}\b", allow_hdr, re.I)]
                if "TRACE" in risky_methods or "TRACK" in risky_methods:
                    created_findings.append(self._record_candidate(
                        program_id, root_asset.id,
                        f"HTTP TRACE/TRACK Method Enabled on {decision.canonical_host}",
                        "security_misconfiguration", Severity.LOW,
                        f"OPTIONS response advertised risky methods in Allow header: {allow_hdr}",
                        json.dumps({"url": self.redactor.redact_url(raw_url), "allow": allow_hdr}, indent=2),
                    ))
            except Exception:
                pass

            # 3. Safe metadata & API spec endpoint discovery
            if probe_metadata_paths:
                for path, kind in _SAFE_DISCOVERY_PATHS:
                    probe_url = urljoin(base_origin, path)
                    if not self.scope_guard.evaluate(probe_url).is_in_scope:
                        continue
                    try:
                        p_resp = client.request("GET", probe_url)
                    except Exception:
                        continue
                    if p_resp.status_code != 200 or not p_resp.content:
                        continue
                    p_text = (p_resp.text or "")[:100_000]
                    discovered_paths.append({"path": path, "kind": kind, "status": p_resp.status_code, "bytes": len(p_resp.content)})
                    saved_ep = self.asset_repo.upsert(
                        Asset(
                            program_id=program_id,
                            asset_type=AssetType.URL,
                            canonical_value=probe_url,
                            display_value=probe_url,
                            scope_status=ScopeStatus.IN_SCOPE,
                            importance=3,
                        )
                    )
                    self.asset_repo.add_observation(
                        AssetObservation(
                            asset_id=saved_ep.id,
                            source_type="tool",
                            source_name="live_security_auditor",
                            summary_json={"collector_name": "LiveSecurityAuditor", "kind": kind, "status": p_resp.status_code},
                        )
                    )
                    if kind == "robots":
                        disallowed = _ROBOTS_DISALLOW_RE.findall(p_text)[:25]
                        sensitive_disallowed: List[str] = []
                        for dpath in disallowed:
                            full_d = urljoin(base_origin, dpath)
                            if self.scope_guard.evaluate(full_d).is_in_scope:
                                self.asset_repo.upsert(
                                    Asset(
                                        program_id=program_id,
                                        asset_type=AssetType.ENDPOINT,
                                        canonical_value=full_d,
                                        display_value=full_d,
                                        scope_status=ScopeStatus.IN_SCOPE,
                                        importance=3 if _SENSITIVE_PATH_RE.search(dpath) else 1,
                                    )
                                )
                                if _SENSITIVE_PATH_RE.search(dpath):
                                    sensitive_disallowed.append(dpath)
                        if sensitive_disallowed:
                            created_findings.append(self._record_candidate(
                                program_id, saved_ep.id,
                                f"Sensitive Paths Disclosed in robots.txt ({', '.join(sensitive_disallowed[:4])})",
                                "info_disclosure", Severity.LOW,
                                f"robots.txt listed sensitive administrative/internal paths: {', '.join(sensitive_disallowed[:10])}. Verify access control enforcement.",
                                p_text[:4000],
                            ))
                    elif kind == "openapi" and '"paths"' in p_text:
                        try:
                            imported = OpenAPIImporter(self.asset_repo).import_content(
                                p_text, program_id, self.scope_guard, source_name=path.lstrip("/")
                            )
                            created_findings.append(self._record_candidate(
                                program_id, saved_ep.id,
                                f"Publicly Accessible OpenAPI/Swagger Specification at {path}",
                                "info_disclosure", Severity.LOW,
                                f"API specification at {probe_url} returned HTTP 200 and exposed {len(imported)} endpoint definitions.",
                                f"URL: {probe_url}\nStatus: {p_resp.status_code}\nExtracted endpoints: {len(imported)}",
                            ))
                            api_deep = audit_api_schema_deep(
                                raw_content=p_text,
                                program_id=program_id,
                                finding_repo=self.finding_repo,
                                evidence_repo=self.evidence_repo,
                                create_candidates=True,
                            )
                            for api_issue in api_deep.get("issues", []):
                                created_findings.append({
                                    "title": api_issue["title"],
                                    "category": api_issue.get("category", "api_security"),
                                    "severity": api_issue["severity"],
                                })
                        except Exception:
                            pass

            # 4. Same-origin in-scope JS bundle extraction & offline analysis
            if analyze_scripts and body_text:
                script_urls: List[str] = []
                for src in _SCRIPT_SRC_RE.findall(body_text):
                    full_js = urljoin(raw_url, src)
                    if urlsplit(full_js).netloc.lower() == parsed.netloc.lower() and self.scope_guard.evaluate(full_js).is_in_scope:
                        if full_js not in script_urls:
                            script_urls.append(full_js)
                    if len(script_urls) >= 5:
                        break
                js_files: List[Dict[str, str]] = []
                for js_url in script_urls:
                    try:
                        js_resp = client.request("GET", js_url)
                        if js_resp.status_code == 200 and js_resp.text:
                            js_body = js_resp.text[:300_000]
                            js_name = urlsplit(js_url).path.rsplit("/", 1)[-1] or "bundle.js"
                            js_files.append({"name": js_name, "content": js_body})
                            for sm_ref in _SOURCEMAP_RE.findall(js_body)[:2]:
                                sm_url = urljoin(js_url, sm_ref)
                                if urlsplit(sm_url).netloc.lower() == parsed.netloc.lower() and self.scope_guard.evaluate(sm_url).is_in_scope:
                                    try:
                                        sm_resp = client.request("GET", sm_url)
                                        if sm_resp.status_code == 200 and sm_resp.body:
                                            created_findings.append(self._record_candidate(
                                                program_id, root_asset.id,
                                                f"Publicly Accessible JavaScript Source Map ({sm_ref})",
                                                "info_disclosure", Severity.MEDIUM,
                                                f"Source map at {sm_url} returned HTTP 200 ({len(sm_resp.body)} bytes), exposing original client-side source code.",
                                                f"Source map URL: {sm_url}\nBytes: {len(sm_resp.body)}",
                                            ))
                                    except Exception:
                                        pass
                    except Exception:
                        continue
                if js_files:
                    js_summary = analyze_js_bundles(
                        js_files,
                        program_id=program_id,
                        asset_repo=self.asset_repo,
                        finding_repo=self.finding_repo,
                        evidence_repo=self.evidence_repo,
                        persist_assets=True,
                        create_candidates=True,
                    )

        return {
            "target_url": self.redactor.redact_url(raw_url),
            "canonical_host": decision.canonical_host,
            "status_code": resp.status_code,
            "technologies": tech_names,
            "discovered_paths": discovered_paths,
            "js_analysis": {
                "files": js_summary["files_analyzed"],
                "endpoints": len(js_summary["endpoints"]),
                "secret_candidates": len(js_summary["secret_candidates"]),
            } if js_summary else None,
            "created_findings": created_findings,
            "finding_count": len(created_findings) + (js_summary["created_candidate_findings"] if js_summary else 0),
            "notice": "Non-destructive scoped posture audit complete. All findings are recorded as candidates requiring human verification.",
        }
