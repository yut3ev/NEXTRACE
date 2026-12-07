"""Tests for Stage 17: Same-Origin Link/Form Crawler, DNS/Email Security (SPF/DMARC/CAA) & Remediation Guidance."""
from __future__ import annotations

import http.server
from pathlib import Path
import socketserver
import threading

from nextrace.analysis.dns_email_auditor import audit_dns_email_posture
from nextrace.domain.enums import MatcherType, ScopeRuleType
from nextrace.domain.models import Program, ScopeRule
from nextrace.http.live_auditor import LiveSecurityAuditor
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import AssetRepository, EvidenceRepository, FindingRepository, ProgramRepository


class _CrawlLabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/":
            body = (
                b'<html><body>'
                b'<a href="/login">Login</a>'
                b'<a href="/debug-err">Diagnostics</a>'
                b'<a href="https://external.invalid/offsite">Offsite</a>'
                b'</body></html>'
            )
        elif self.path == "/login":
            body = (
                b'<html><body><form method="POST" action="/login">'
                b'<input name="user"><input type="password" name="pass"><button>Go</button>'
                b'</form></body></html>'
            )
        elif self.path == "/debug-err":
            body = b"<html><body>Traceback (most recent call last): ValueError in views.py</body></html>"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_dns_email_auditor_detects_spf_dmarc_caa_with_remediation(tmp_path):
    db = Database(tmp_path / "dns.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
        prog = ProgramRepository(db).create(Program(name="DNS Target"))
        finding_repo = FindingRepository(db)
        ev_repo = EvidenceRepository(db)
        guard = ScopeGuard([
            ScopeRule(program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="example.edu.eg"),
        ])

        def fake_resolver(name: str, rtype: str):
            if name == "example.edu.eg" and rtype == "TXT":
                return ["v=spf1 +all"]
            if name == "_dmarc.example.edu.eg" and rtype == "TXT":
                return ["v=DMARC1; p=none; rua=mailto:dmarc@example.edu.eg"]
            return []

        res = audit_dns_email_posture(
            "example.edu.eg",
            program_id=prog.id,
            scope_guard=guard,
            finding_repo=finding_repo,
            evidence_repo=ev_repo,
            create_candidates=True,
            resolver=fake_resolver,
        )
        rules = {i["rule_id"] for i in res["issues"]}
        assert "dns-spf-plus-all" in rules
        assert "dns-dmarc-none" in rules
        assert "dns-missing-caa" in rules
        assert len(res["persisted_finding_ids"]) == 3

        stored = finding_repo.list_by_program(prog.id)
        assert all(f.remediation_md and len(f.remediation_md) > 20 for f in stored)

        # IP literals must be safely skipped
        skipped = audit_dns_email_posture("127.0.0.1")
        assert skipped["skipped"] is True
    finally:
        db.close()


def test_live_auditor_same_origin_crawler_forms_leaks_and_remediation(tmp_path):
    server = socketserver.TCPServer(("127.0.0.1", 0), _CrawlLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db = Database(tmp_path / "crawl.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
        prog = ProgramRepository(db).create(Program(name="Crawl Target"))
        asset_repo = AssetRepository(db)
        finding_repo = FindingRepository(db)
        ev_repo = EvidenceRepository(db)
        guard = ScopeGuard([
            ScopeRule(program_id=prog.id, rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.IP, pattern="127.0.0.1"),
        ])

        auditor = LiveSecurityAuditor(
            scope_guard=guard,
            asset_repo=asset_repo,
            finding_repo=finding_repo,
            evidence_repo=ev_repo,
            allow_private_networks=True,
        )
        res = auditor.audit_url(
            prog.id,
            f"http://127.0.0.1:{port}/",
            probe_metadata_paths=False,
            analyze_scripts=False,
            crawl_internal_pages=True,
        )
        crawled_urls = {p["url"] for p in res["crawled_pages"]}
        assert any("/login" in u for u in crawled_urls)
        assert any("/debug-err" in u for u in crawled_urls)
        assert not any("external.invalid" in u for u in crawled_urls)

        stored = finding_repo.list_by_program(prog.id)
        cats = {f.category for f in stored}
        assert "csrf_surface" in cats
        assert "insecure_transport" in cats
        assert "error_disclosure" in cats
        assert all(f.remediation_md for f in stored)
    finally:
        db.close()
        server.shutdown()
