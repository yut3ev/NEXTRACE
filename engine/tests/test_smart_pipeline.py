import json
from pathlib import Path
from types import SimpleNamespace
import tempfile

import pytest

from nextrace.domain.enums import AssetType, JobStatus, MatcherType, ScopeRuleType, ScopeStatus
from nextrace.domain.models import Asset, Program, ScopeRule
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
from nextrace.jobs.smart_pipeline import SmartAssessmentPipeline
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
    db = Database(tmpdir / "pipeline.db")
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
    prog = dispatcher.program_repo.create(Program(name="Smart Pipeline Target"))
    dispatcher.scope_repo.create(ScopeRule(
        program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True
    ))
    return db, dispatcher, prog, store


def test_smart_pipeline_denies_out_of_scope_target():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, store = _setup(Path(tmpdir))
        try:
            pipeline = SmartAssessmentPipeline(
                dispatcher.scope_repo, dispatcher.asset_repo, dispatcher.job_repo, dispatcher.finding_repo,
                evidence_repo=dispatcher.evidence_repo, secret_store=store,
            )
            with pytest.raises(PermissionError, match="outside program scope"):
                pipeline.run(prog, "outside.evil.org")
        finally:
            db.close()


def test_smart_pipeline_runs_5_stages_and_prioritizes_targets():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, store = _setup(Path(tmpdir))
        try:
            # Seed a fingerprinted vulnerable tech asset & high-value endpoint
            dispatcher.asset_repo.upsert(Asset(
                program_id=prog.id, asset_type=AssetType.TECHNOLOGY,
                canonical_value="next.js@14.0.0", display_value="Next.js@14.0.0", scope_status=ScopeStatus.IN_SCOPE,
            ))
            dispatcher.asset_repo.upsert(Asset(
                program_id=prog.id, asset_type=AssetType.ENDPOINT,
                canonical_value="GET /api/v1/admin/orders/{order_id}", display_value="[GET] /api/v1/admin/orders/{order_id}",
                scope_status=ScopeStatus.IN_SCOPE, importance=4,
            ))

            def fake_osint_get(url: str, headers: dict, timeout: float):
                if "crt.sh" in url:
                    return 200, json.dumps([{"name_value": "api.example.com\nauth.example.com"}])
                return 200, "[]"

            pipeline = SmartAssessmentPipeline(
                dispatcher.scope_repo, dispatcher.asset_repo, dispatcher.job_repo, dispatcher.finding_repo,
                evidence_repo=dispatcher.evidence_repo, secret_store=store, osint_http_get=fake_osint_get,
            )
            result = pipeline.run(
                prog,
                "example.com",
                osint_providers=["crtsh"],
                include_active=True,
                active_approved=False,
                run_subfinder=False,
            )
            assert result["status"] == "completed"
            assert len(result["stages"]) == 5
            assert result["stages"][0]["status"] == "completed"
            assert result["stages"][1]["status"] == "completed"
            # Active stage must remain blocked without explicit approval
            assert result["stages"][2]["status"] == "blocked"
            assert result["stages"][3]["status"] == "completed"
            assert result["stages"][4]["status"] == "completed"

            intel = result["intelligence"]
            assert intel["counts"]["in_scope_assets"] >= 4
            assert intel["counts"]["cisa_kev_alerts"] >= 1
            assert len(intel["prioritized_targets"]) >= 2
            top_target = intel["prioritized_targets"][0]
            assert "/admin/orders/{order_id}" in top_target["value"]
            assert top_target["priority_score"] >= 60

            # Job events persisted for the timeline
            events = dispatcher.job_repo.list_events(result["job_id"])
            assert len(events) >= 4

            # IPC pipeline.summary returns matching intelligence
            summary_resp = dispatcher.dispatch(IPCRequest(
                request_id="req-sum", command="pipeline.summary", payload={"program_id": prog.id}
            ))
            assert summary_resp.success is True
            assert summary_resp.data["counts"]["cisa_kev_alerts"] >= 1
        finally:
            db.close()



def test_active_pipeline_chains_typed_outputs_between_dns_http_and_crawl_stages(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, store = _setup(Path(tmpdir))
        try:
            calls = []

            class FakeAdapter:
                def __init__(self, name):
                    self.name = name

                def detect(self):
                    return True

            class FakeRegistry:
                adapters = {
                    "dnsx": FakeAdapter("dnsx"),
                    "httpx": FakeAdapter("httpx"),
                    "katana": FakeAdapter("katana"),
                    "ffuf": FakeAdapter("ffuf"),
                }

            class FakeOrchestrator:
                def __init__(self, *args, **kwargs):
                    pass

                def run_adapter_job_sync(self, job, adapter, targets):
                    calls.append((adapter.name, list(targets)))
                    if adapter.name == "dnsx":
                        dispatcher.asset_repo.upsert(Asset(
                            program_id=prog.id, asset_type=AssetType.DOMAIN,
                            canonical_value="www.example.com", display_value="www.example.com",
                            scope_status=ScopeStatus.IN_SCOPE,
                        ))
                    elif adapter.name == "httpx":
                        dispatcher.asset_repo.upsert(Asset(
                            program_id=prog.id, asset_type=AssetType.URL,
                            canonical_value="https://www.example.com/", display_value="https://www.example.com/",
                            scope_status=ScopeStatus.IN_SCOPE,
                        ))
                    return JobStatus.COMPLETED

            class AllowedEgress:
                def evaluate(self, activity):
                    return SimpleNamespace(allowed=True, reason="test boundary verified")

            monkeypatch.setattr("nextrace.jobs.smart_pipeline.JobOrchestrator", FakeOrchestrator)
            monkeypatch.setattr("nextrace.jobs.smart_pipeline.NetworkEgressPolicy", AllowedEgress)

            pipeline = SmartAssessmentPipeline(
                dispatcher.scope_repo, dispatcher.asset_repo, dispatcher.job_repo, dispatcher.finding_repo,
                evidence_repo=None, secret_store=store,
            )
            pipeline._load_registry = lambda: FakeRegistry()
            result = pipeline.run(
                prog, "example.com", osint_providers=[], include_active=True,
                active_approved=True, run_subfinder=False,
                path_discovery_config={"wordlist_path": "/tmp/authorized-wordlist.txt", "rate_limit": 1},
            )

            assert calls == [
                ("dnsx", ["example.com"]),
                ("httpx", ["www.example.com"]),
                ("katana", ["https://www.example.com/"]),
                ("ffuf", ["https://www.example.com/"]),
            ]
            assert result["stages"][2]["status"] == "completed"
        finally:
            db.close()
