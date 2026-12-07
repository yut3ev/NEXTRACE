import hashlib
import json
from pathlib import Path
import tempfile

from nextrace.ai.mock_provider import MockAIProvider
from nextrace.cli import main as cli_main
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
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


def _make_dispatcher(tmpdir: Path, with_mock_ai: bool = False):
    db = Database(tmpdir / "workflow.db")
    migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    MigrationRunner(db, migrations_dir).run_pending_migrations()
    secret_store = SecretStore(tmpdir)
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
        secret_store=secret_store,
        ai_provider_factory=(lambda _store, _model: MockAIProvider()) if with_mock_ai else None,
    )
    return db, dispatcher


def _call(dispatcher: CommandDispatcher, command: str, payload: dict):
    return dispatcher.dispatch(IPCRequest(request_id=f"req-{command}", command=command, payload=payload))


def test_full_end_to_end_ipc_findings_evidence_imports_and_reports():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher = _make_dispatcher(Path(tmpdir))
        try:
            # 1. Create two programs for isolation testing
            prog_a = _call(dispatcher, "programs.create", {"name": "Program Alpha"}).data
            prog_b = _call(dispatcher, "programs.create", {"name": "Program Beta"}).data

            # 2. Scope rules supporting domain, url_prefix, ip, cidr, scheme, and port
            r_domain = _call(dispatcher, "scope.create_rule", {
                "program_id": prog_a["id"], "rule_type": "include", "matcher_type": "domain",
                "pattern": "example.com", "wildcard": True, "scheme": "https", "port": 443,
            })
            assert r_domain.success is True
            r_cidr = _call(dispatcher, "scope.create_rule", {
                "program_id": prog_a["id"], "rule_type": "include", "matcher_type": "cidr",
                "pattern": "203.0.113.0/24",
            })
            assert r_cidr.success is True
            r_bad_port = _call(dispatcher, "scope.create_rule", {
                "program_id": prog_a["id"], "matcher_type": "domain", "pattern": "example.com", "port": 70000,
            })
            assert r_bad_port.success is False and r_bad_port.error["code"] == "INVALID_ARGUMENTS"

            # 3. Persistent HAR + OpenAPI imports behind ScopeGuard + RedactionEngine
            har_doc = json.dumps({
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.com/v1/orders/42?token=secret-query-token",
                                "headers": [{"name": "Authorization", "value": "Bearer super-secret-jwt"}],
                            },
                            "response": {"status": 200, "headers": []},
                            "time": 12,
                        },
                        {
                            "request": {"method": "GET", "url": "https://outside.evil.test/leak"},
                            "response": {"status": 200, "headers": []},
                            "time": 5,
                        },
                    ]
                }
            })
            har_res = _call(dispatcher, "imports.har", {
                "program_id": prog_a["id"], "filename": "capture.har", "content": har_doc,
            })
            assert har_res.success is True
            assert har_res.data["imported_exchanges"] == 2
            assert har_res.data["in_scope_assets"] == 1
            assert har_res.data["out_of_scope_assets"] == 1
            assert har_res.data["network_used"] is False

            openapi_doc = json.dumps({
                "openapi": "3.0.3",
                "servers": [{"url": "https://api.example.com"}],
                "paths": {
                    "/v1/orders/{order_id}": {"get": {"summary": "Read order"}},
                    "/v1/admin/users": {"delete": {"summary": "Delete user"}},
                },
            })
            oa_res = _call(dispatcher, "imports.openapi", {
                "program_id": prog_a["id"], "filename": "spec.json", "content": openapi_doc,
            })
            assert oa_res.success is True
            assert oa_res.data["imported_endpoints"] == 2
            assert oa_res.data["in_scope_endpoints"] == 2

            assets = _call(dispatcher, "assets.list", {"program_id": prog_a["id"]}).data
            assert len(assets) == 4
            assert all("secret-query-token" not in a["display_value"] for a in assets)

            # Observations recorded with import provenance
            obs = _call(dispatcher, "assets.observations", {"program_id": prog_a["id"], "asset_id": assets[0]["id"]}).data
            assert len(obs) >= 1 and obs[0]["source_type"] == "import"

            # Asset diff summary
            diff_res = _call(dispatcher, "assets.diff", {"program_id": prog_a["id"]})
            assert diff_res.success is True
            assert diff_res.data["summary"]["current_count"] == 4

            # 4. Create redacted evidence with exact cross-platform SHA-256 hash
            ev_res = _call(dispatcher, "evidence.create", {
                "program_id": prog_a["id"],
                "evidence_type": "http_exchange",
                "title": "Cross-tenant GET /v1/orders/42",
                "content": "GET /v1/orders/42 HTTP/1.1\r\nAuthorization: Bearer top-secret-token\r\n\r\nHTTP/1.1 200 OK",
            })
            assert ev_res.success is True
            ev_id = ev_res.data["id"]

            ev_content = _call(dispatcher, "evidence.get_content", {
                "program_id": prog_a["id"], "evidence_id": ev_id,
            })
            assert ev_content.success is True
            assert "top-secret-token" not in ev_content.data["content"]
            assert hashlib.sha256(ev_content.data["content"].encode("utf-8")).hexdigest() == ev_content.data["content_sha256"]

            # Cross-program isolation on evidence read
            cross_ev = _call(dispatcher, "evidence.get_content", {
                "program_id": prog_b["id"], "evidence_id": ev_id,
            })
            assert cross_ev.success is False and cross_ev.error["code"] == "NOT_FOUND"

            # 5. Create findings manually, verify duplicate detection & evidence-gated verification
            f1 = _call(dispatcher, "findings.create", {
                "program_id": prog_a["id"],
                "title": "BOLA on /v1/orders/{order_id} with Bearer leak-token-123",
                "category": "BOLA",
                "severity": "high",
                "confidence": "high",
                "impact": "Tenant A can read Tenant B order records.",
            })
            assert f1.success is True
            assert f1.data["status"] == "candidate"
            assert "leak-token-123" not in f1.data["title"]
            assert len(f1.data["taxonomy"]["cwe"]) >= 1

            # Cannot verify without evidence
            unverified_attempt = _call(dispatcher, "findings.update_status", {
                "finding_id": f1.data["id"],
                "new_status": "verified",
                "review_reason": "Trying without evidence",
            })
            assert unverified_attempt.success is False
            assert unverified_attempt.error["code"] == "EVIDENCE_REQUIRED"

            # Link evidence -> verify succeeds
            linked = _call(dispatcher, "findings.link_evidence", {
                "program_id": prog_a["id"], "finding_id": f1.data["id"], "evidence_id": ev_id,
            })
            assert linked.success is True and ev_id in linked.data["evidence_ids"]

            verified = _call(dispatcher, "findings.update_status", {
                "finding_id": f1.data["id"],
                "new_status": "verified",
                "review_reason": "Reproduced with two separate accounts and linked redacted exchange.",
            })
            assert verified.success is True and verified.data["status"] == "verified"

            # Second similar finding on same asset triggers duplicate detector
            f2 = _call(dispatcher, "findings.create", {
                "program_id": prog_a["id"],
                "title": "BOLA on /v1/orders/{order_id} with Bearer [REDACTED_TOKEN] check",
                "category": "BOLA",
                "severity": "high",
            })
            assert f2.success is True
            assert len(f2.data["potential_duplicates"]) == 1

            # 6. Authoritative engine report generation across all 5 formats
            for fmt in ("markdown", "html", "json", "csv", "sarif"):
                rep = _call(dispatcher, "reports.generate", {
                    "program_id": prog_a["id"], "format": fmt, "verified_only": True,
                })
                assert rep.success is True
                assert rep.data["counts"]["findings"] == 1
                assert rep.data["counts"]["verified"] == 1
                assert "leak-token-123" not in rep.data["content"]

            # 7. Storage status
            storage = _call(dispatcher, "storage.status", {})
            assert storage.success is True and storage.data["configured"] is True
        finally:
            db.close()


def test_ai_ipc_consent_redaction_and_secret_store():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher = _make_dispatcher(Path(tmpdir), with_mock_ai=True)
        try:
            prog = _call(dispatcher, "programs.create", {"name": "AI Program"}).data
            ev = _call(dispatcher, "evidence.create", {
                "program_id": prog["id"],
                "evidence_type": "log_snippet",
                "title": "Auth trace",
                "content": "Authorization: Bearer my-secret-value\nResponse: 200 OK",
            }).data

            # Initial status: unconfigured & offline
            st0 = _call(dispatcher, "ai.status", {}).data
            assert st0["configured"] is False
            assert st0["offline_mode"] is True

            # Configure BYOK key securely; key is never returned in status
            st1 = _call(dispatcher, "ai.configure", {
                "api_key": "test-dummy-key-not-real",
                "model_id": "gemini-2.5-flash",
                "offline_mode": False,
            })
            assert st1.success is True
            assert st1.data["configured"] is True
            assert st1.data["offline_mode"] is False
            assert "test-dummy-key-not-real" not in json.dumps(st1.data)

            # Preview redacts secrets and lists real evidence IDs
            prev = _call(dispatcher, "ai.preview", {
                "program_id": prog["id"],
                "analysis_type": "target_overview",
                "user_notes": "Check auth boundary",
            })
            assert prev.success is True
            assert ev["id"] in prev.data["available_evidence_ids"]
            assert "my-secret-value" not in json.dumps(prev.data)

            # Analyze without consent_granted=True must be rejected
            denied = _call(dispatcher, "ai.analyze", {
                "program_id": prog["id"],
                "analysis_type": "target_overview",
                "consent_granted": False,
            })
            assert denied.success is False and denied.error["code"] == "CONSENT_REQUIRED"

            # Analyze with consent_granted=True succeeds via MockAIProvider
            analyzed = _call(dispatcher, "ai.analyze", {
                "program_id": prog["id"],
                "analysis_type": "target_overview",
                "consent_granted": True,
            })
            assert analyzed.success is True
            assert "summary" in analyzed.data

            # Clear key removes it cleanly
            cleared = _call(dispatcher, "ai.configure", {"clear_key": True})
            assert cleared.success is True and cleared.data["configured"] is False
        finally:
            db.close()


def test_cli_subcommand_accepts_data_dir(tmp_path: Path, capsys):
    assert cli_main(["--data-dir", str(tmp_path), "--migrate"]) == 0
    capsys.readouterr()
    assert cli_main(["programs", "--data-dir", str(tmp_path)]) == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["status"] == "ok"
    assert captured["data"] == []
