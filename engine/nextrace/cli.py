import argparse
import json
import logging
import os
from pathlib import Path
import signal
import sqlite3
import sys
import threading
from typing import Any, Optional, Sequence

from nextrace.config import get_default_data_dir, setup_engine_logging
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCError, IPCEvent, parse_ipc_line, serialize_ipc_event, serialize_ipc_response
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
from nextrace.web import LocalWebServer

logger = logging.getLogger("nextrace.engine")


class ReadOnlyDatabase:
    """SQLite connection opened in URI read-only mode for local CLI queries."""

    def __init__(self, path: Path):
        resolved = path.expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Database does not exist: {resolved}")
        self.path = resolved
        self.conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self.conn.close()


def _json_value(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return value


def _read_command(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    try:
        db = ReadOnlyDatabase(Path(args.db))
    except (OSError, sqlite3.Error) as exc:
        return {"status": "error", "error": {"code": "DATABASE_UNAVAILABLE", "message": str(exc)}}, 2
    try:
        program_repo = ProgramRepository(db)
        if args.command == "programs":
            programs = program_repo.list_all(include_archived=args.include_archived)
            return {"status": "ok", "data": [_json_value(item) for item in programs]}, 0

        if not getattr(args, "program_id", None):
            return {"status": "error", "error": {"code": "INVALID_ARGUMENT", "message": "--program-id is required"}}, 2
        if not program_repo.get(args.program_id):
            return {"status": "error", "error": {"code": "PROGRAM_NOT_FOUND", "message": "Program does not exist"}}, 2

        if args.command == "assets":
            result = AssetRepository(db).list_by_program(args.program_id)
            return {"status": "ok", "data": [_json_value(item) for item in result]}, 0
        if args.command == "findings":
            result = FindingRepository(db).list_by_program(args.program_id)
            return {"status": "ok", "data": [_json_value(item) for item in result]}, 0
        if args.command == "coverage":
            from nextrace.standards.repository import StandardsChecklistRepository

            repo = StandardsChecklistRepository(db)
            return {
                "status": "ok",
                "data": {"summary": repo.coverage_summary(args.program_id), "items": repo.list_by_program(args.program_id)},
            }, 0
        if args.command in {"cloud-candidates", "wordlist"}:
            if not isinstance(args.domain, str) or not args.domain.strip():
                return {"status": "error", "error": {"code": "INVALID_ARGUMENT", "message": "--domain is required"}}, 2
            guard = ScopeGuard(ScopeRuleRepository(db).list_by_program(args.program_id))
            decision = guard.evaluate(args.domain)
            if not decision.is_in_scope:
                return {"status": "error", "error": {"code": "SCOPE_DENIED", "message": "Domain is outside this program's include scope"}}, 2
            if decision.canonical_host != args.domain:
                return {"status": "error", "error": {"code": "INVALID_ARGUMENT", "message": "--domain must be a canonical hostname, not a URL or noncanonical value"}}, 2
            if args.command == "cloud-candidates":
                from nextrace.cloud.candidates import suggest_cloud_candidates
                candidates = suggest_cloud_candidates(decision.canonical_host, guard)
                return {"status": "ok", "data": candidates, "notice": "Offline unverified candidates only; no resource existence was checked."}, 0
            from nextrace.wordlists.local_generator import WordlistInputError, generate_wordlist
            try:
                words = generate_wordlist(args.files, scope=args.domain)
            except WordlistInputError as exc:
                return {"status": "error", "error": {"code": "INVALID_INPUT", "message": str(exc)}}, 2
            return {"status": "ok", "data": words, "notice": "Derived locally from supplied files; no URL was fetched."}, 0
        return {"status": "not_available", "error": {"code": "NOT_AVAILABLE", "message": "Command is not integrated"}}, 3
    except sqlite3.DatabaseError as exc:
        if args.command == "coverage" and ("no such table" in str(exc).lower()):
            return {
                "status": "not_available",
                "error": {"code": "NOT_AVAILABLE", "message": "Coverage checklist tables are not present in this database; no coverage is reported."},
            }, 3
        return {"status": "error", "error": {"code": "DATABASE_QUERY_FAILED", "message": str(exc)}}, 2
    finally:
        db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NEXTRACE Security Engine (IPC, web, and local read-only CLI)")
    parser.add_argument("--ipc", action="store_true", help="Start engine in IPC sidecar mode (stdin/stdout)")
    parser.add_argument("--web", action="store_true", help="Start Local Web Mode on loopback with the real engine")
    parser.add_argument("--web-root", type=str, default=None, help="Built frontend directory for --web")
    parser.add_argument("--port", type=int, default=1420, help="Local Web Mode port (127.0.0.1 only)")
    parser.add_argument("--data-dir", type=str, default=None, help="Custom application data directory")
    parser.add_argument("--migrate", action="store_true", help="Run database migrations and exit")
    parser.add_argument("--ping", action="store_true", help="Quick self-check and exit")
    parser.add_argument("--encrypted-db", action="store_true", help="Use SQLCipher with an OS-keyring-managed database key")
    parser.add_argument("--db", default=None, help="Path to a local SQLite database (read-only for subcommands)")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("programs", help="List locally stored programs")\
        .add_argument("--include-archived", action="store_true", help="Include archived programs")
    for command, help_text in (
        ("assets", "List locally stored assets for a program"),
        ("findings", "List locally stored findings for a program"),
        ("coverage", "Show persisted standards coverage, if available"),
        ("cloud-candidates", "Generate offline, unverified cloud resource name candidates"),
        ("wordlist", "Generate a local wordlist from selected JS/URL text files"),
    ):
        sub = subparsers.add_parser(command, help=help_text)
        sub.add_argument("--program-id", required=True, help="Program ID to query")
        if command in {"cloud-candidates", "wordlist"}:
            sub.add_argument("--domain", required=True, help="In-scope domain for candidate generation")
        if command == "wordlist":
            sub.add_argument("--files", nargs="+", required=True, help="Local JS/URL/text input files; network URLs are rejected")
    for sub in subparsers.choices.values():
        sub.add_argument("--db", default=argparse.SUPPRESS, help="Path to a local SQLite database (read-only)")
        sub.add_argument("--data-dir", default=argparse.SUPPRESS, help="Custom application data directory")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command:
        default_db = Path(args.data_dir) / "nextrace.db" if args.data_dir else get_default_data_dir() / "nextrace.db"
        args.db = args.db or str(default_db)
        result, exit_code = _read_command(args)
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return exit_code

    data_dir = Path(args.data_dir) if args.data_dir else get_default_data_dir()
    setup_engine_logging(data_dir / "logs")
    logger.info("Initializing NEXTRACE Engine with data dir: %s", data_dir)
    db_path = data_dir / "nextrace.db"
    use_encrypted_db = args.encrypted_db or os.environ.get("NEXTRACE_ENCRYPT_DATABASE") == "1"
    db = Database.open_encrypted_with_keyring(db_path) if use_encrypted_db else Database(db_path)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled = Path(sys._MEIPASS) / "migrations"
        migrations_dir = bundled if bundled.exists() else Path(__file__).resolve().parent.parent / "migrations"
    else:
        migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    applied = MigrationRunner(db, migrations_dir).run_pending_migrations()
    if applied:
        logger.info("Applied migrations: %s", applied)
    if args.migrate:
        print(f"Migrations complete. Applied: {applied}")
        return 0
    if args.ping:
        print("NEXTRACE Engine OK")
        return 0
    dispatcher = CommandDispatcher(
        program_repo=ProgramRepository(db), scope_repo=ScopeRuleRepository(db), asset_repo=AssetRepository(db),
        job_repo=JobRepository(db), finding_repo=FindingRepository(db), settings_repo=SettingsRepository(db),
        audit_repo=AuditRepository(db), database=db, evidence_repo=EvidenceRepository(db),
    )
    if args.web:
        web_root = Path(args.web_root) if args.web_root else _default_web_root()
        web_server = LocalWebServer(dispatcher, web_root=web_root, port=args.port)
        dispatcher.event_sink = web_server.emit_event
        dispatcher._orchestrator.event_sink = web_server.emit_event
        try:
            web_server.serve_forever()
        except KeyboardInterrupt:
            logger.info("Local Web Mode stopped by user")
            web_server.shutdown()
    elif args.ipc:
        run_ipc_loop(dispatcher)
    else:
        print("NEXTRACE Engine v0.1.1 ready. Use --ipc for sidecar mode or --help for options.")
    return 0


def run_ipc_loop(dispatcher: CommandDispatcher) -> None:
    """Read newline-delimited JSON IPC requests and emit responses to STDOUT."""
    logger.info("NEXTRACE IPC sidecar loop started. Listening on STDIN...")
    output_lock = threading.Lock()

    def emit_event(event: dict) -> None:
        ipc_event = IPCEvent(
            job_id=event.get("job_id"), event_type=event.get("event_type", "JOB_EVENT"),
            payload={"level": event.get("level", "info"), "message_safe": event.get("message_safe", ""),
                     "details_redacted_json": event.get("details_redacted_json", {}), "timestamp": event.get("timestamp")},
        )
        with output_lock:
            sys.stdout.write(serialize_ipc_event(ipc_event) + "\n")
            sys.stdout.flush()

    dispatcher.event_sink = emit_event
    dispatcher._orchestrator.event_sink = emit_event

    def handle_signal(sig, frame):
        logger.info("Received termination signal %s, exiting cleanly...", sig)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    for line in sys.stdin:
        clean_line = line.strip()
        if not clean_line:
            continue
        try:
            response = serialize_ipc_response(dispatcher.dispatch(parse_ipc_line(clean_line)))
        except IPCError as err:
            response = serialize_ipc_response({"protocol_version": "1.0", "request_id": "unknown", "success": False, "error": err.to_dict()})
        except Exception as err:
            logger.exception("Unexpected error in IPC loop: %s", err)
            response = serialize_ipc_response({"protocol_version": "1.0", "request_id": "unknown", "success": False,
                                               "error": {"code": "FATAL_ERROR", "message": str(err)}})
        with output_lock:
            sys.stdout.write(response + "\n")
            sys.stdout.flush()


def _default_web_root() -> Path:
    configured = os.environ.get("NEXTRACE_WEB_ROOT")
    if configured:
        return Path(configured)
    candidates = [Path.cwd() / "apps" / "desktop" / "dist", Path(__file__).resolve().parents[2] / "apps" / "desktop" / "dist"]
    return next((candidate for candidate in candidates if candidate.is_dir()), candidates[0])


def web_main() -> None:
    """Console entry point for `nextrace-web`."""
    if "--web" not in sys.argv:
        sys.argv.append("--web")
    raise SystemExit(main())


if __name__ == "__main__":
    raise SystemExit(main())
