"""Tests for Stage 18: DNS/IP/ASN Intelligence, Parameter Discovery, Sitemap Extraction & CVSS v3.1."""
from __future__ import annotations

import json
from pathlib import Path

from nextrace.analysis.param_discovery import discover_parameters_from_assets
from nextrace.domain.enums import AssetType, Confidence, FindingStatus, MatcherType, ScopeRuleType, ScopeStatus, Severity
from nextrace.domain.models import Asset, Finding, Program, ScopeRule
from nextrace.findings.cvss import calculate_cvss_v31, estimate_cvss_for_finding
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
from nextrace.osint.ip_asn_intel import enrich_dns_and_asn
from nextrace.reporting.generator import ReportGenerator
from nextrace.scope.guard import ScopeGuard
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


def test_cvss_v31_official_vectors_and_report_integration():
    # Official FIRST CVSS v3.1 test vectors
    crit = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert crit["base_score"] == 9.8
    assert crit["rating"] == "Critical"

    med = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert med["base_score"] == 6.1
    assert med["rating"] == "Medium"

    est = estimate_cvss_for_finding("bola", "high")
    assert est["base_score"] == 8.1
    assert est["rating"] == "High"

    prog = Program(name="CVSS Report Target")
    finding = Finding(
        program_id=prog.id,
        title="BOLA on Orders",
        category="bola",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        status=FindingStatus.NEEDS_REVIEW,
    )
    gen = ReportGenerator()
    md = gen.generate_markdown(prog, [finding], [], [])
    assert "CVSS v3.1:" in md
    assert "8.1" in md
    j = json.loads(gen.generate_json(prog, [finding], [], []))
    assert j["findings"][0]["cvss"]["base_score"] == 8.1


def test_dns_ip_asn_intel_enrichment_and_persistence(tmp_path):
    db = Database(tmp_path / "asn.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
        prog = ProgramRepository(db).create(Program(name="ASN Target"))
        asset_repo = AssetRepository(db)
        guard = ScopeGuard([
            ScopeRule(program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="app.example.com"),
        ])

        def fake_dns(name: str, rtype: str):
            return {"A": ["203.0.113.10"], "CNAME": ["edge.cdn.example"], "NS": ["ns1.example.com"]}.get(rtype, [])

        def fake_asn(ip: str):
            return {"ip": ip, "asn": "AS64512", "org": "Example Cloud Inc.", "prefix": "203.0.113.0/24", "country": "US"}

        res = enrich_dns_and_asn(
            "app.example.com",
            program_id=prog.id,
            scope_guard=guard,
            asset_repo=asset_repo,
            persist=True,
            dns_resolver=fake_dns,
            asn_lookup=fake_asn,
        )
        assert res["ip_count"] == 1
        assert res["records"]["CNAME"] == ["edge.cdn.example"]
        assert res["asn_intelligence"][0]["asn"] == "AS64512"
        assert res["persisted_ip_assets"] == 1
    finally:
        db.close()


def test_parameter_discovery_and_ipc_commands(tmp_path):
    assets = [
        Asset(
            program_id="p1",
            asset_type=AssetType.ENDPOINT,
            canonical_value="https://app.example.com/api/orders/{order_id}?next=https://x.test&callback_url=http://a&q=hello",
            display_value="orders",
            scope_status=ScopeStatus.IN_SCOPE,
        )
    ]
    res = discover_parameters_from_assets(assets)
    by_name = {p["name"]: p for p in res["parameters"]}
    assert by_name["order_id"]["risk_bucket"] == "bola_idor"
    assert by_name["callback_url"]["risk_bucket"] == "ssrf"
    assert by_name["next"]["risk_bucket"] == "open_redirect"
    assert by_name["q"]["risk_bucket"] == "input_review"

    db = Database(tmp_path / "ipc18.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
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
        )
        r_cvss = dispatcher.dispatch(IPCRequest(request_id="c1", command="findings.cvss", payload={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}))
        assert r_cvss.success is True
        assert r_cvss.data["base_score"] == 9.8

        r_params = dispatcher.dispatch(IPCRequest(request_id="p1", command="analysis.param_discovery", payload={"urls": ["https://a.test/u/{user_id}?file=report.pdf"]}))
        assert r_params.success is True
        assert r_params.data["unique_parameters"] == 2
    finally:
        db.close()
