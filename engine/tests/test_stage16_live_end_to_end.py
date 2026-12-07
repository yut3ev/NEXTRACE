"""Real unmocked end-to-end tests against a local 127.0.0.1 HTTP lab server.

Verifies HardenedHttpClient, LiveSecurityAuditor, ScopedReplayLab.compare_batch,
and SmartAssessmentPipeline with zero HTTP client mocks so interface mismatches
or regressions are caught immediately.
"""
from __future__ import annotations

import http.server
import json
from pathlib import Path
import socketserver
import threading

from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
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

_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "E2E Lab", "version": "1.0.0"},
    "paths": {
        "/api/v1/admin/export": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/api/v1/profile": {
            "put": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"role": {"type": "string"}, "is_admin": {"type": "boolean"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}


class _MiniLabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def _common(self, ct: str) -> None:
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/2.4.49")

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        self._common("text/plain")
        self.send_header("Allow", "GET, OPTIONS, TRACE")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/":
            body = b'<html><body><script src="/app.js"></script></body></html>'
            self.send_response(200)
            self._common("text/html")
            self.send_header("Content-Security-Policy", "default-src * 'unsafe-inline'")
            self.send_header("Set-Cookie", "sid=test123; Path=/")
            self.send_header("X-Cache", "HIT")
            self.send_header("Cache-Control", "public, max-age=300")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin/debug\n"
            self.send_response(200)
            self._common("text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/openapi.json":
            body = json.dumps(_SPEC).encode()
            self.send_response(200)
            self._common("application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/app.js":
            body = b"const api='/api/v1/admin/export';\n//# sourceMappingURL=app.js.map\n"
            self.send_response(200)
            self._common("application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/app.js.map":
            body = b'{"version":3,"sources":["index.ts"]}'
            self.send_response(200)
            self._common("application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/v1/orders/42":
            body = b'{"order_id":42,"owner":"alice","total":99}'
            self.send_response(200)
            self._common("application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self._common("text/plain")
            self.end_headers()


def test_real_unmocked_live_pipeline_and_auth_matrix_e2e(tmp_path):
    server = socketserver.TCPServer(("127.0.0.1", 0), _MiniLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    db = Database(tmp_path / "e2e.db")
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

        prog = dispatcher.dispatch(IPCRequest(request_id="1", command="programs.create", payload={"name": "E2E Lab"})).data
        pid = prog["id"]
        dispatcher.dispatch(IPCRequest(
            request_id="2",
            command="scope.create_rule",
            payload={"program_id": pid, "rule_type": "include", "matcher_type": "ip", "pattern": "127.0.0.1"},
        ))

        pipe = dispatcher.dispatch(IPCRequest(
            request_id="3",
            command="pipeline.run",
            payload={
                "program_id": pid,
                "target": base_url,
                "run_live_audit": True,
                "active_approved": True,
                "allow_private_networks": True,
            },
        ))
        assert pipe.success is True
        # Stage 2 must NOT query public OSINT for 127.0.0.1
        assert "OSINT providers: 0" in pipe.data["stages"][1]["detail"]
        # Stage 3 must run built_in_live_auditor and produce findings
        assert "built_in_live_auditor" in pipe.data["stages"][2]["detail"]

        # Auth Matrix batch with real HardenedHttpClient must detect BOLA on /api/v1/orders/42
        matrix = dispatcher.dispatch(IPCRequest(
            request_id="4",
            command="lab.auth_matrix_batch",
            payload={
                "program_id": pid,
                "allow_private_networks": True,
                "urls": [f"{base_url}/api/v1/orders/42"],
                "identities": [
                    {"name": "user_a", "headers": {"Authorization": "Bearer a"}},
                    {"name": "user_b", "headers": {"Authorization": "Bearer b"}},
                ],
                "create_candidates": True,
            },
        ))
        assert matrix.success is True
        assert matrix.data["tested_count"] == 1
        assert matrix.data["flagged_count"] == 1

        findings = dispatcher.dispatch(IPCRequest(request_id="5", command="findings.list", payload={"program_id": pid})).data
        categories = {f["category"] for f in findings}
        titles = " | ".join(f["title"] for f in findings)
        assert "cors_misconfiguration" in categories
        assert "csp_weakness" in categories
        assert "cache_poisoning" in categories
        assert "mass_assignment" in categories
        assert "BOLA" in categories
        assert "Source Map" in titles
        assert "robots.txt" in titles

        summary = dispatcher.dispatch(IPCRequest(request_id="6", command="pipeline.summary", payload={"program_id": pid})).data
        assert summary["counts"]["cisa_kev_alerts"] >= 1
        assert summary["counts"]["attack_chains"] >= 3
    finally:
        db.close()
        server.shutdown()
