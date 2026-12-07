import json
from pathlib import Path
from types import SimpleNamespace
import tempfile

import pytest

from nextrace.analysis.cve_matcher import query_live_osv_and_kev
from nextrace.domain.enums import AssetType, MatcherType, ScopeRuleType, ScopeStatus
from nextrace.domain.models import Asset, Program, ScopeRule
from nextrace.http.client import ScopeDenialError
from nextrace.http.live_auditor import LiveSecurityAuditor
from nextrace.http.replay_lab import ScopedReplayLab
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.jobs.smart_pipeline import SmartAssessmentPipeline
from nextrace.scope.guard import ScopeGuard
from nextrace.security.secrets import SecretStore
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    AssetRepository,
    AuditRepository,
    EvidenceRepository,
    FindingRepository,
    JobRepository,
    ProgramRepository,
    ScopeRuleRepository,
    SettingsRepository,
)


def _setup(tmpdir: Path):
    db = Database(tmpdir / "stage12.db")
    MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
    store = SecretStore(tmpdir)
    dispatcher = CommandDispatcher(
        program_repo=ProgramRepository(db),
        scope_repo=ScopeRuleRepository(db),
        asset_repo=AssetRepository(db),
        job_repo=JobRepository(db),
        finding_repo=FindingRepository(db),
        settings_repo=SettingsRepository(db),
        audit_repo=AuditRepository(db),
        database=db,
        evidence_repo=EvidenceRepository(db),
        secret_store=store,
    )
    prog = dispatcher.program_repo.create(Program(name="Deep Assessment Target"))
    dispatcher.scope_repo.create(ScopeRule(
        program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True
    ))
    return db, dispatcher, prog, store


class _FakeLiveClient:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def request(self, method: str, url: str, headers=None, **kwargs):
        hdrs = headers or {}
        if method == "OPTIONS":
            return SimpleNamespace(status_code=200, content=b"", text="", headers={"Allow": "GET, POST, OPTIONS, TRACE"})
        if url.endswith("/openapi.json"):
            spec = json.dumps({"openapi": "3.0.3", "servers": [{"url": "https://api.example.com"}], "paths": {"/v1/orders/{id}": {"get": {"summary": "Order"}}}})
            return SimpleNamespace(status_code=200, content=spec.encode(), text=spec, headers={"Content-Type": "application/json"})
        if url.endswith("/app.js"):
            js = 'const ep = "/api/v1/internal/export"; const AWS = "AKIA1234567890ABCDEF";'
            return SimpleNamespace(status_code=200, content=js.encode(), text=js, headers={"Content-Type": "application/javascript"})
        if url.rstrip("/") == "https://api.example.com":
            html = '<html><head><script src="/app.js"></script></head><body>__NEXT_DATA__</body></html>'
            resp_headers = {
                "Server": "nginx/1.18.0",
                "X-Powered-By": "Next.js 14.0.0",
                "Access-Control-Allow-Origin": hdrs.get("Origin", "*"),
                "Access-Control-Allow-Credentials": "true",
                "Set-Cookie": "sid=secret_val; Path=/",
            }
            return SimpleNamespace(status_code=200, content=html.encode(), text=html, headers=resp_headers)
        return SimpleNamespace(status_code=404, content=b"", text="", headers={})


def test_built_in_live_security_auditor_discovers_cors_headers_openapi_tech_and_js():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, _ = _setup(Path(tmpdir))
        try:
            guard = ScopeGuard(dispatcher.scope_repo.list_by_program(prog.id))
            auditor = LiveSecurityAuditor(
                guard, dispatcher.asset_repo, dispatcher.finding_repo, dispatcher.evidence_repo,
                client_factory=_FakeLiveClient,
            )

            with pytest.raises(ScopeDenialError):
                auditor.audit_url(prog.id, "https://outside.evil.org")

            res = auditor.audit_url(prog.id, "https://api.example.com")
            assert res["status_code"] == 200
            assert any("Nginx" in t for t in res["technologies"])
            assert any("Next.js" in t for t in res["technologies"])
            assert any(p["path"] == "/openapi.json" for p in res["discovered_paths"])
            assert res["js_analysis"]["files"] == 1
            assert res["js_analysis"]["secret_candidates"] >= 1
            assert res["finding_count"] >= 5  # CORS, headers, cookie, TRACE, OpenAPI, JS secret

            findings = dispatcher.finding_repo.list_by_program(prog.id)
            assert any(f.category == "cors_misconfiguration" and f.severity.value == "high" for f in findings)
            # Every finding has linked SHA-256 evidence and is NEVER auto-verified
            assert all(len(f.evidence_ids) >= 1 and f.status.value == "needs_review" for f in findings)
        finally:
            db.close()


def test_batch_auth_matrix_bola_runner_creates_candidate_findings():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, _ = _setup(Path(tmpdir))
        try:
            class FakeBolaClient:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return None

                def request(self, method: str, url: str, headers=None, **kwargs):
                    auth = (headers or {}).get("Authorization", "")
                    if "/orders/42" in url and ("user-a" in auth or "user-b" in auth):
                        body = '{"id":42,"owner":"tenantA","total":9900}'
                        return SimpleNamespace(status_code=200, content=body.encode(), text=body, headers={"Content-Type": "application/json"})
                    if "/profile" in url and "user-a" in auth:
                        body = '{"user":"alice"}'
                        return SimpleNamespace(status_code=200, content=body.encode(), text=body, headers={"Content-Type": "application/json"})
                    return SimpleNamespace(status_code=403, content=b'{"error":"forbidden"}', text='{"error":"forbidden"}', headers={})

            guard = ScopeGuard(dispatcher.scope_repo.list_by_program(prog.id))
            lab = ScopedReplayLab(guard, evidence_repo=dispatcher.evidence_repo, finding_repo=dispatcher.finding_repo, client_factory=FakeBolaClient)
            res = lab.compare_batch(
                prog.id,
                [
                    {"method": "GET", "url": "https://api.example.com/v1/orders/42"},
                    {"method": "GET", "url": "https://api.example.com/v1/profile"},
                    {"method": "GET", "url": "https://outside.evil.org/v1/orders/42"},
                ],
                [
                    {"label": "User A", "headers": {"Authorization": "Bearer user-a"}},
                    {"label": "User B", "headers": {"Authorization": "Bearer user-b"}},
                    {"label": "Anon", "headers": {}},
                ],
                create_candidates=True,
            )
            assert res["tested_count"] == 2
            assert len(res["skipped_out_of_scope"]) == 1
            assert res["flagged_count"] == 1
            assert len(res["created_findings"]) == 1
            assert "BOLA" in res["created_findings"][0]["title"]
        finally:
            db.close()


def test_live_osv_and_cisa_kev_sync_with_mocked_feeds():
    def fake_post(url: str, body: dict, timeout: float):
        assert "osv.dev" in url
        return 200, json.dumps({
            "results": [{"vulns": [{"id": "GHSA-test-1234", "aliases": ["CVE-2024-99999"], "summary": "Critical auth bypass in demo package"}]}]
        })

    def fake_get(url: str, timeout: float):
        assert "cisa.gov" in url
        return 200, json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-99999"}]})

    asset = Asset(program_id="p1", asset_type=AssetType.TECHNOLOGY, canonical_value="express@4.17.1", display_value="express@4.17.1", scope_status=ScopeStatus.IN_SCOPE)
    res = query_live_osv_and_kev(assets=[asset], http_post=fake_post, http_get=fake_get)
    assert res["osv_synced"] is True
    assert res["kev_synced"] is True
    assert any(h["cve"] == "CVE-2024-99999" and h["cisa_kev"] is True for h in res["hypotheses"])


def test_smart_pipeline_runs_built_in_live_auditor_when_approved():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, store = _setup(Path(tmpdir))
        try:
            pipeline = SmartAssessmentPipeline(
                dispatcher.scope_repo, dispatcher.asset_repo, dispatcher.job_repo, dispatcher.finding_repo,
                evidence_repo=dispatcher.evidence_repo, secret_store=store,
                osint_http_get=lambda _u, _h, _t: (200, "[]"),
                live_client_factory=_FakeLiveClient,
            )
            res = pipeline.run(
                prog,
                "api.example.com",
                osint_providers=["crtsh"],
                include_active=True,
                active_approved=True,
                run_subfinder=False,
            )
            assert res["stages"][2]["status"] == "completed"
            assert "built_in_live_auditor" in res["stages"][2]["detail"]
            assert res["intelligence"]["counts"]["findings"] >= 5
            assert res["intelligence"]["counts"]["cisa_kev_alerts"] >= 1
        finally:
            db.close()
