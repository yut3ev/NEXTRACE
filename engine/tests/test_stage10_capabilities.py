import json
from pathlib import Path
from types import SimpleNamespace
import tempfile

import pytest

from nextrace.analysis.cve_matcher import match_local_cves
from nextrace.analysis.har_auditor import audit_har_passive
from nextrace.analysis.js_analyzer import analyze_js_bundles
from nextrace.analysis.tech_fingerprint import fingerprint_from_har
from nextrace.domain.enums import MatcherType, ScopeRuleType
from nextrace.domain.models import Program, ScopeRule
from nextrace.http.client import ScopeDenialError
from nextrace.http.multi_importer import MultiFormatImporter, MultiImportError
from nextrace.http.replay_lab import ScopedReplayLab
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
from nextrace.osint.providers import OSINTAggregator
from nextrace.scope.guard import ScopeGuard
from nextrace.security.egress import LocalLabEgressBackend, NetworkEgressPolicy, WindowsFirewallEgressBackend
from nextrace.adapters.registry import ToolRegistry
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


def _setup_env(tmpdir: Path):
    db = Database(tmpdir / "stage10.db")
    MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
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
    )
    prog = dispatcher.program_repo.create(Program(name="Stage 10 Program"))
    dispatcher.scope_repo.create(ScopeRule(
        program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True
    ))
    dispatcher.scope_repo.create(ScopeRule(
        program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.CIDR, pattern="203.0.113.0/24"
    ))
    return db, dispatcher, prog, secret_store


def _call(dispatcher: CommandDispatcher, command: str, payload: dict):
    return dispatcher.dispatch(IPCRequest(request_id=f"r-{command}", command=command, payload=payload))


def test_osint_aggregator_free_and_byok_providers_enforce_scope():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, secret_store = _setup_env(Path(tmpdir))
        try:
            def fake_get(url: str, headers: dict, timeout: float):
                if "crt.sh" in url:
                    return 200, json.dumps([
                        {"name_value": "api.example.com\noutside.evil.org", "issuer_name": "Let's Encrypt"},
                    ])
                if "web.archive.org" in url:
                    return 200, json.dumps([
                        ["original", "statuscode", "timestamp"],
                        ["https://portal.example.com/login?token=secret123", "200", "20260101"],
                        ["https://other.org/ignored", "200", "20260101"],
                    ])
                if "api.shodan.io" in url:
                    return 200, json.dumps({"subdomains": ["admin", "dev"]})
                return 404, "{}"

            agg = OSINTAggregator(dispatcher.asset_repo, secret_store=secret_store, http_get=fake_get)
            providers = agg.list_providers()
            assert len(providers) == 9
            assert any(p["id"] == "crtsh" and p["ready"] for p in providers)
            assert any(p["id"] == "shodan" and not p["ready"] for p in providers)

            # Configure Shodan BYOK key
            updated = agg.configure_key("shodan", api_key="dummy-shodan-key")
            assert updated["key_configured"] is True

            guard = ScopeGuard(dispatcher.scope_repo.list_by_program(prog.id))
            res = agg.query(prog.id, "example.com", guard, ["crtsh", "wayback", "shodan"], persist=True)
            assert res["persisted_count"] == 4  # api, portal URL, admin, dev
            assert res["rejected_out_of_scope"] == 2  # outside.evil.org + other.org
            assets = dispatcher.asset_repo.list_by_program(prog.id)
            assert all("evil.org" not in a.canonical_value for a in assets)
            assert all("secret123" not in a.display_value for a in assets)
            obs = dispatcher.asset_repo.list_observations(assets[0].id)
            assert obs[0].source_type == "osint"
        finally:
            db.close()


def test_js_analyzer_har_auditor_and_tech_fingerprinter():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, _ = _setup_env(Path(tmpdir))
        try:
            # 1. Offline JS & Source-Map Analyzer
            js_code = """
            const api = "/api/v2/admin/export";
            const ws = "wss://api.example.com/live?token=secret_ws_tok";
            const q = "query GetTenantOrders { orders { id } }";
            const AWS_KEY = "AKIA1234567890ABCDEF";
            const DEBUG = true;
            //# sourceMappingURL=app.bundle.js.map
            """
            js_res = analyze_js_bundles(
                [{"name": "app.bundle.js", "content": js_code}],
                program_id=prog.id,
                asset_repo=dispatcher.asset_repo,
                finding_repo=dispatcher.finding_repo,
                evidence_repo=dispatcher.evidence_repo,
                persist_assets=True,
                create_candidates=True,
            )
            assert "/api/v2/admin/export" in js_res["endpoints"]
            assert "query GetTenantOrders" in js_res["graphql_operations"]
            assert len(js_res["sourcemaps"]) == 1
            assert len(js_res["secret_candidates"]) >= 2
            assert all("AKIA1234567890ABCDEF" not in json.dumps(s) for s in js_res["secret_candidates"])
            assert js_res["created_candidate_findings"] >= 2

            # 2. Passive HAR Auditor + Offline Tech Fingerprinter
            har_doc = json.dumps({
                "log": {
                    "entries": [{
                        "request": {"method": "GET", "url": "https://api.example.com/dashboard", "headers": []},
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Server", "value": "nginx/1.18.0"},
                                {"name": "X-Powered-By", "value": "Next.js 14.0.0"},
                                {"name": "Access-Control-Allow-Origin", "value": "*"},
                                {"name": "Access-Control-Allow-Credentials", "value": "true"},
                                {"name": "Set-Cookie", "value": "session_id=abc123; Path=/"},
                            ],
                            "content": {"text": "<html>__NEXT_DATA__ Traceback (most recent call last): SQLSTATE[42000]</html>"},
                        },
                    }]
                }
            })
            audit = audit_har_passive(har_doc, program_id=prog.id, finding_repo=dispatcher.finding_repo, evidence_repo=dispatcher.evidence_repo, create_candidates=True)
            kinds = {i["kind"] for i in audit["issues"]}
            assert "permissive_cors" in kinds
            assert "missing_hsts" in kinds
            assert "cookie_flags_session_id" in kinds
            assert "error_leak_python_traceback" in kinds
            assert audit["created_candidate_findings"] >= 4

            tech = fingerprint_from_har(har_doc, program_id=prog.id, asset_repo=dispatcher.asset_repo, persist=True)
            names = {t["name"] for t in tech["technologies"]}
            assert "Nginx" in names and "Next.js" in names
            assert tech["persisted_assets"] >= 2

            # 3. Local CVE / SBOM / KEV Matcher against fingerprinted tech + package.json
            cve_res = match_local_cves(
                assets=dispatcher.asset_repo.list_by_program(prog.id),
                manifest_type="package_json",
                manifest_content=json.dumps({"dependencies": {"lodash": "^4.17.15", "next": "14.0.0"}}),
            )
            cves = {h["cve"] for h in cve_res["hypotheses"]}
            assert "CVE-2025-29927" in cves  # CISA KEV on Next.js
            assert "CVE-2021-23337" in cves  # Lodash
            assert "CVE-2021-23017" in cves  # Nginx 1.18.0 < 1.20.1
            assert cve_res["kev_count"] >= 1
        finally:
            db.close()


def test_scoped_replay_lab_diff_and_redaction():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, _ = _setup_env(Path(tmpdir))
        try:
            class FakeClient:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return None

                def request(self, method: str, url: str, headers=None, **kwargs):
                    auth = (headers or {}).get("Authorization", "")
                    if "user-a" in auth or "user-b" in auth:
                        body = '{"order_id":42,"owner":"tenant_a","secret":"Bearer leak_body_token"}'
                        return SimpleNamespace(status_code=200, content=body.encode(), text=body, headers={"Content-Type": "application/json", "Set-Cookie": "sid=secretcookie"})
                    body = '{"error":"unauthorized"}'
                    return SimpleNamespace(status_code=401, content=body.encode(), text=body, headers={"Content-Type": "application/json"})

            guard = ScopeGuard(dispatcher.scope_repo.list_by_program(prog.id))
            lab = ScopedReplayLab(guard, evidence_repo=dispatcher.evidence_repo, client_factory=FakeClient)

            # Out-of-scope target is refused
            with pytest.raises(ScopeDenialError):
                lab.compare_identities(prog.id, "https://outside.evil.org/api", "GET", [{"label": "A", "headers": {}}])

            res = lab.compare_identities(
                prog.id,
                "https://api.example.com/v1/orders/42",
                "GET",
                [
                    {"label": "User A", "headers": {"Authorization": "Bearer user-a"}},
                    {"label": "User B", "headers": {"Authorization": "Bearer user-b"}},
                    {"label": "Anon", "headers": {}},
                ],
                save_evidence=True,
            )
            assert res["evidence_id"] is not None
            assert res["comparisons"][0]["review_signal"] == "potential_access_control_review"
            assert res["comparisons"][1]["review_signal"] == "divergent_or_denied"
            assert "leak_body_token" not in json.dumps(res)
            assert "secretcookie" not in json.dumps(res)
        finally:
            db.close()


def test_multi_format_importers_and_surface_graph_ipc():
    with tempfile.TemporaryDirectory() as tmpdir:
        db, dispatcher, prog, _ = _setup_env(Path(tmpdir))
        try:
            guard = ScopeGuard(dispatcher.scope_repo.list_by_program(prog.id))
            imp = MultiFormatImporter(dispatcher.asset_repo)

            # XXE rejected
            with pytest.raises(MultiImportError, match="XXE"):
                imp.import_content("burp_xml", '<!DOCTYPE foo [<!ENTITY xxe "bad">]><items/>', prog.id, guard)

            # Burp XML
            burp = "<items><item><url>https://api.example.com/burp?token=sec</url><method>POST</method><status>200</status></item></items>"
            assert imp.import_content("burp_xml", burp, prog.id, guard)["in_scope"] == 1

            # ZAP JSON
            zap = json.dumps({"site": [{"@name": "https://zap.example.com", "alerts": [{"name": "CSP", "instances": [{"uri": "https://zap.example.com/app"}]}]}]})
            assert imp.import_content("zap_json", zap, prog.id, guard)["in_scope"] == 2

            # Postman v2.1
            postman = json.dumps({"item": [{"name": "Get User", "request": {"method": "GET", "url": {"raw": "https://api.example.com/users/1"}}}]})
            assert imp.import_content("postman", postman, prog.id, guard)["in_scope"] == 1

            # GraphQL Introspection
            gql = json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "Query", "fields": [{"name": "me"}, {"name": "adminUsers"}]}]}}})
            assert imp.import_content("graphql", gql, prog.id, guard)["persisted_assets"] == 2

            # Nmap XML
            nmap = '<nmaprun><host><address addr="203.0.113.10"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port></ports></host></nmaprun>'
            assert imp.import_content("nmap_xml", nmap, prog.id, guard)["in_scope"] == 2

            # CSV & JSONL
            assert imp.import_content("csv", "url\nhttps://csv.example.com/a\n", prog.id, guard)["in_scope"] == 1
            assert imp.import_content("jsonl", '{"host":"jsonl.example.com"}\n', prog.id, guard)["in_scope"] == 1

            # Surface Graph via IPC
            graph_resp = _call(dispatcher, "graph.surface", {"program_id": prog.id})
            assert graph_resp.success is True
            assert graph_resp.data["summary"]["total_nodes"] >= 8
            assert graph_resp.data["summary"]["total_edges"] >= 7

            # Egress status via IPC
            eg_resp = _call(dispatcher, "egress.status", {})
            assert eg_resp.success is True
            assert "supported_backends" in eg_resp.data
        finally:
            db.close()


def test_local_lab_egress_backend_blocks_public_ips_and_allows_loopback(monkeypatch):
    backend = LocalLabEgressBackend()
    ok, reason = backend.verify()
    assert ok is False
    assert "does not isolate the child process" in reason
    # Address validation is useful as a helper, but it is not process-level enforcement.
    assert backend.wrap_argv(["httpx", "-u", "http://127.0.0.1:3000"], ["127.0.0.1"]) == ["httpx", "-u", "http://127.0.0.1:3000"]
    assert backend.wrap_argv(["httpx"], ["192.168.1.50", "10.0.0.5"]) == ["httpx"]

    with pytest.raises(ValueError, match="refused non-private address"):
        backend.wrap_argv(["httpx"], ["127.0.0.1", "93.184.216.34"])

    monkeypatch.setenv("NEXTRACE_EGRESS_BACKEND", "local_lab")
    policy = NetworkEgressPolicy()
    dec = policy.evaluate("active_http")
    assert dec.allowed is False
    assert dec.enforcement == "unavailable"
    assert "does not isolate the child process" in dec.reason



def test_windows_firewall_backend_fails_closed_until_process_policy_exists(monkeypatch):
    backend = WindowsFirewallEgressBackend()
    monkeypatch.setattr("nextrace.security.egress.os.name", "nt")
    ok, reason = backend.verify()
    assert ok is False
    assert "not implemented" in reason
    assert "fail-closed" in reason

    with pytest.raises(RuntimeError, match="process-bound egress enforcement is not implemented"):
        backend.wrap_argv(["httpx", "-u", "https://in-scope.example"], ["203.0.113.10"])


def test_windows_firewall_backend_never_claims_admin_is_enforcement(monkeypatch):
    from nextrace.security.egress import NetworkEgressPolicy

    monkeypatch.setenv("NEXTRACE_EGRESS_BACKEND", "windows_firewall")
    monkeypatch.setattr("nextrace.security.egress.os.name", "nt")
    decision = NetworkEgressPolicy().evaluate("active_http")
    assert decision.allowed is False
    assert decision.enforcement == "unavailable"
    assert "not implemented" in decision.reason



def test_tool_registry_exposes_additive_execution_capability_gate(tmp_path):
    manifest = tmp_path / "tool-manifest.yaml"
    manifest.write_text(
        "tools:\\n"
        "  - id: custom-discovery\\n"
        "    title: Custom Discovery\\n"
        "    executable: nextrace-tool-that-does-not-exist\\n"
        "    capability: custom_discovery\\n"
        "    network_activity: provider_dependent_passive\\n",
        encoding="utf-8",
    )
    registry = ToolRegistry(manifest)
    status = registry.get_tool_status("custom-discovery")

    assert status["status"] == "missing"
    assert status["execution_readiness"] == "blocked"
    assert status["execution_gate"]["checks"] == {
        "binary_installed": False,
        "dedicated_adapter": False,
        "health_check": False,
        "egress_enforcement": True,
    }
    assert set(status["execution_gate"]["blockers"]) == {
        "binary_installed", "dedicated_adapter", "health_check"
    }
    # Existing API fields remain present for backwards compatibility.
    assert status["execution_supported"] is False
    assert status["active_execution_allowed"] is False
