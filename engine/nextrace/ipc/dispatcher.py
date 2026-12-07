import importlib.util
import logging
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from nextrace.ai.consent_pipeline import ConsentPipeline
from nextrace.ai.gemini_provider import GeminiProvider
from nextrace.analysis.api_deep_auditor import audit_api_schema_deep
from nextrace.analysis.cicd_auditor import audit_cicd_config
from nextrace.analysis.cloud_iam_auditor import audit_cloud_iam_config
from nextrace.analysis.correlation_engine import synthesize_attack_chains
from nextrace.analysis.csp_dom_auditor import audit_csp_policy
from nextrace.analysis.cve_matcher import match_local_cves, query_live_osv_and_kev
from nextrace.analysis.dns_email_auditor import audit_dns_email_posture
from nextrace.analysis.har_auditor import audit_har_passive
from nextrace.analysis.finding_review import review_finding
from nextrace.analysis.iac_auditor import audit_iac_files
from nextrace.analysis.js_analyzer import analyze_js_bundles
from nextrace.analysis.jwt_analyzer import analyze_jwts
from nextrace.analysis.oauth_logic_auditor import audit_oauth_and_business_logic_har
from nextrace.analysis.param_discovery import discover_parameters_from_assets
from nextrace.analysis.sast_analyzer import analyze_source_sast
from nextrace.analysis.surface_graph import build_attack_surface_graph
from nextrace.analysis.tech_fingerprint import fingerprint_from_har
from nextrace.analysis.tls_dns_auditor import audit_tls_posture, inspect_cname_takeover_candidates
from nextrace.analysis.web_surface_auditor import audit_har_web_surface
from nextrace.domain.diff import calculate_asset_diff
from nextrace.domain.enums import (
    AnalysisType,
    AuditEventType,
    Confidence,
    EvidenceType,
    FindingStatus,
    JobStatus,
    JobType,
    MatcherType,
    ScopeRuleType,
    Severity,
)
from nextrace.domain.models import AuditEvent, Finding, Job, JobEvent, Program, ScopeRule
from nextrace.findings.cvss import calculate_cvss_v31, estimate_cvss_for_finding
from nextrace.findings.dedup import DuplicateDetector
from nextrace.findings.taxonomy import finding_taxonomy
from nextrace.http.client import ScopeDenialError
from nextrace.http.har_importer import HarImportError, HarImporter, MAX_HAR_INLINE_BYTES
from nextrace.http.live_auditor import LiveSecurityAuditor
from nextrace.http.multi_importer import MultiFormatImporter, MultiImportError
from nextrace.http.openapi_importer import MAX_OPENAPI_INLINE_BYTES, OpenAPIImportError, OpenAPIImporter
from nextrace.http.replay_lab import ScopedReplayLab
from nextrace.ipc.protocol import IPCError, IPCRequest, IPCResponse
from nextrace.jobs.orchestrator import JobOrchestrator
from nextrace.jobs.smart_pipeline import SmartAssessmentPipeline, score_and_prioritize_program
from nextrace.osint.ip_asn_intel import enrich_dns_and_asn
from nextrace.osint.providers import OSINTAggregator
from nextrace.planning.test_planner import TestPlanner, planned_test_to_dict
from nextrace.reporting.generator import ReportGenerator
from nextrace.scope.canonicalizer import ScopeCanonicalizationError, parse_and_canonicalize_target
from nextrace.scope.guard import ScopeGuard
from nextrace.scope.matcher import normalize_domain_pattern
from nextrace.security.egress import NetworkEgressPolicy
from nextrace.security.redaction import RedactionEngine
from nextrace.security.secrets import SecretStore
from nextrace.standards.repository import StandardsChecklistRepository, StandardsValidationError
from nextrace.storage.database import Database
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

logger = logging.getLogger("nextrace.ipc.dispatcher")


class CommandDispatcher:
    """
    Allowlisted command dispatcher routing IPC messages safely.
    Strictly forbids arbitrary shell execution or untrusted paths.
    """

    def __init__(
        self,
        program_repo: ProgramRepository,
        scope_repo: ScopeRuleRepository,
        asset_repo: AssetRepository,
        job_repo: JobRepository,
        finding_repo: FindingRepository,
        settings_repo: SettingsRepository,
        audit_repo: AuditRepository,
        event_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
        database: Optional[Database] = None,
        evidence_repo: Optional[EvidenceRepository] = None,
        secret_store: Optional[SecretStore] = None,
        ai_provider_factory: Optional[Callable[[SecretStore, str], Any]] = None,
    ):
        self.program_repo = program_repo
        self.scope_repo = scope_repo
        self.asset_repo = asset_repo
        self.job_repo = job_repo
        self.finding_repo = finding_repo
        self.settings_repo = settings_repo
        self.audit_repo = audit_repo
        self.event_sink = event_sink
        self.database = database
        self.evidence_repo = evidence_repo
        self._secret_store = secret_store
        self._ai_provider_factory = ai_provider_factory or (lambda store, model: GeminiProvider(store, model_id=model))
        self._orchestrator = JobOrchestrator(
            self.job_repo,
            self.scope_repo,
            self.asset_repo,
            finding_repo=self.finding_repo,
            evidence_repo=self.evidence_repo,
            event_sink=self.event_sink,
        )
        self._job_threads: Dict[str, threading.Thread] = {}
        self._job_threads_lock = threading.Lock()

        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "ping": self._cmd_ping,
            "system.ping": self._cmd_ping,
            "tools.registry": self._cmd_tools_registry,
            "programs.list": self._cmd_programs_list,
            "programs.get": self._cmd_programs_get,
            "programs.create": self._cmd_programs_create,
            "scope.list": self._cmd_scope_list,
            "scope.create_rule": self._cmd_scope_create_rule,
            "scope.delete_rule": self._cmd_scope_delete_rule,
            "scope.evaluate": self._cmd_scope_evaluate,
            "assets.list": self._cmd_assets_list,
            "assets.observations": self._cmd_assets_observations,
            "assets.diff": self._cmd_assets_diff,
            "imports.har": self._cmd_imports_har,
            "imports.openapi": self._cmd_imports_openapi,
            "imports.multi": self._cmd_imports_multi,
            "osint.providers": self._cmd_osint_providers,
            "osint.configure_key": self._cmd_osint_configure_key,
            "osint.query": self._cmd_osint_query,
            "osint.ip_asn_intel": self._cmd_osint_ip_asn_intel,
            "analysis.js_offline": self._cmd_analysis_js_offline,
            "analysis.har_audit": self._cmd_analysis_har_audit,
            "analysis.tech_fingerprint": self._cmd_analysis_tech_fingerprint,
            "analysis.jwt_audit": self._cmd_analysis_jwt_audit,
            "analysis.api_deep_audit": self._cmd_analysis_api_deep_audit,
            "analysis.attack_chains": self._cmd_analysis_attack_chains,
            "analysis.cname_takeover": self._cmd_analysis_cname_takeover,
            "analysis.sast_offline": self._cmd_analysis_sast_offline,
            "analysis.iac_audit": self._cmd_analysis_iac_audit,
            "analysis.oauth_logic_audit": self._cmd_analysis_oauth_logic_audit,
            "analysis.csp_audit": self._cmd_analysis_csp_audit,
            "analysis.cloud_iam_audit": self._cmd_analysis_cloud_iam_audit,
            "analysis.cicd_audit": self._cmd_analysis_cicd_audit,
            "analysis.web_surface_audit": self._cmd_analysis_web_surface_audit,
            "analysis.dns_email_audit": self._cmd_analysis_dns_email_audit,
            "analysis.param_discovery": self._cmd_analysis_param_discovery,
            "findings.cvss": self._cmd_findings_cvss,
            "lab.auth_compare": self._cmd_lab_auth_compare,
            "lab.auth_matrix_batch": self._cmd_lab_auth_matrix_batch,
            "audit.live_posture": self._cmd_audit_live_posture,
            "audit.tls_posture": self._cmd_audit_tls_posture,
            "graph.surface": self._cmd_graph_surface,
            "intel.match_cves": self._cmd_intel_match_cves,
            "intel.sync_osv_kev": self._cmd_intel_sync_osv_kev,
            "egress.status": self._cmd_egress_status,
            "pipeline.run": self._cmd_pipeline_run,
            "pipeline.run_async": self._cmd_pipeline_run_async,
            "pipeline.summary": self._cmd_pipeline_summary,
            "planner.plan": self._cmd_planner_plan,
            "jobs.list": self._cmd_jobs_list,
            "jobs.preflight": self._cmd_jobs_preflight,
            "jobs.run": self._cmd_jobs_run,
            "jobs.cancel": self._cmd_jobs_cancel,
            "jobs.resume": self._cmd_jobs_resume,
            "database.backup": self._cmd_database_backup,
            "storage.status": self._cmd_storage_status,
            "jobs.get": self._cmd_jobs_get,
            "jobs.list_events": self._cmd_jobs_list_events,
            "findings.list": self._cmd_findings_list,
            "findings.get": self._cmd_findings_get,
            "findings.create": self._cmd_findings_create,
            "findings.link_evidence": self._cmd_findings_link_evidence,
            "findings.duplicates": self._cmd_findings_duplicates,
            "findings.update_status": self._cmd_findings_update_status,
            "evidence.list": self._cmd_evidence_list,
            "evidence.create": self._cmd_evidence_create,
            "evidence.get_content": self._cmd_evidence_get_content,
            "reports.generate": self._cmd_reports_generate,
            "ai.status": self._cmd_ai_status,
            "ai.configure": self._cmd_ai_configure,
            "ai.test_connection": self._cmd_ai_test_connection,
            "ai.preview": self._cmd_ai_preview,
            "ai.analyze": self._cmd_ai_analyze,
            "standards.list": self._cmd_standards_list,
            "standards.set_status": self._cmd_standards_set_status,
            "standards.link_finding": self._cmd_standards_link_finding,
            "standards.link_evidence": self._cmd_standards_link_evidence,
            "cloud.candidates": self._cmd_cloud_candidates,
            "wordlists.generate": self._cmd_wordlists_generate,
            "settings.get": self._cmd_settings_get,
            "settings.set": self._cmd_settings_set,
            "settings.list": self._cmd_settings_list,
            "audit.list": self._cmd_audit_list,
        }

    def register_handler(self, command: str, handler: Callable[[Dict[str, Any]], Any]) -> None:
        self._handlers[command] = handler

    def dispatch(self, req: IPCRequest) -> IPCResponse:
        handler = self._handlers.get(req.command)
        if not handler:
            logger.warning("Rejected unpermitted IPC command: %s", req.command)
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error={
                    "code": "COMMAND_NOT_FOUND",
                    "message": f"Command '{req.command}' is not in allowlisted IPC commands",
                },
            )

        try:
            result = handler(req.payload)
            return IPCResponse(
                request_id=req.request_id,
                success=True,
                data=result,
            )
        except IPCError as err:
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error=err.to_dict(),
            )
        except Exception as err:
            logger.exception("Internal error processing IPC command: %s", req.command)
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error={
                    "code": "INTERNAL_ERROR",
                    "message": str(err),
                },
            )

    # Core Handlers
    def _cmd_ping(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return {"pong": True, "engine": "nextrace", "version": "0.1.1"}

    def _cmd_tools_registry(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        manifest_path = Path(__file__).resolve().parent.parent.parent.parent / "config" / "tool-manifest.yaml"
        if not manifest_path.exists():
            manifest_path = Path(__file__).resolve().parent.parent.parent / "config" / "tool-manifest.yaml"
        from nextrace.adapters.registry import ToolRegistry
        registry = ToolRegistry(manifest_path)
        return registry.list_all_tools()

    def _cmd_programs_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        include_archived = payload.get("include_archived", False)
        programs = self.program_repo.list_all(include_archived)
        return [p.model_dump() for p in programs]

    def _cmd_programs_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        prog = self.program_repo.get(pid)
        return prog.model_dump() if prog else None

    def _cmd_programs_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = payload.get("name")
        if not name or not name.strip():
            raise IPCError("INVALID_ARGUMENTS", "Program name cannot be empty")
        prog = Program(
            name=name.strip(),
            policy_url=payload.get("policy_url"),
            description=payload.get("description"),
        )
        created = self.program_repo.create(prog)
        return created.model_dump()

    def _cmd_scope_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        rules = self.scope_repo.list_by_program(pid)
        return [r.model_dump() for r in rules]

    def _cmd_scope_create_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        pattern = payload.get("pattern")
        if not pid or not isinstance(pattern, str) or not pattern.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id and pattern are required")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        try:
            rule_type = ScopeRuleType(payload.get("rule_type", "include"))
            matcher_type = MatcherType(payload.get("matcher_type", "domain"))
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Invalid rule_type or matcher_type") from None

        raw_scheme = payload.get("scheme")
        scheme: Optional[str] = None
        if raw_scheme is not None and str(raw_scheme).strip():
            scheme = str(raw_scheme).strip().lower()
            if scheme not in {"http", "https"}:
                raise IPCError("INVALID_ARGUMENTS", "scheme must be 'http' or 'https'")

        raw_port = payload.get("port")
        port: Optional[int] = None
        if raw_port is not None and str(raw_port).strip() != "":
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                raise IPCError("INVALID_ARGUMENTS", "port must be an integer between 1 and 65535") from None
            if not 1 <= port <= 65535:
                raise IPCError("INVALID_ARGUMENTS", "port must be an integer between 1 and 65535")

        clean_pattern = pattern.strip()
        wildcard_flag = bool(payload.get("wildcard", False)) if matcher_type == MatcherType.DOMAIN else False
        try:
            if matcher_type == MatcherType.DOMAIN:
                canon_host, pattern_wild = normalize_domain_pattern(clean_pattern)
                wildcard_flag = wildcard_flag or pattern_wild
                clean_pattern = f"*.{canon_host}" if pattern_wild else canon_host
            elif matcher_type == MatcherType.URL_PREFIX:
                parse_and_canonicalize_target(clean_pattern)
        except ScopeCanonicalizationError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

        rule = ScopeRule(
            program_id=pid,
            rule_type=rule_type,
            matcher_type=matcher_type,
            pattern=clean_pattern,
            scheme=scheme,
            port=port,
            wildcard=wildcard_flag,
            notes=payload.get("notes"),
        )
        created = self.scope_repo.create(rule)
        self._safe_audit(
            AuditEventType.SCOPE_CHANGED,
            "scope_rule",
            created.id,
            f"Added {created.rule_type.value} {created.matcher_type.value} rule '{created.pattern}'",
        )
        return created.model_dump()

    def _cmd_scope_delete_rule(self, payload: Dict[str, Any]) -> Dict[str, bool]:
        rid = payload.get("rule_id")
        if not rid:
            raise IPCError("INVALID_ARGUMENTS", "rule_id is required")
        deleted = self.scope_repo.delete(rid)
        return {"deleted": deleted}

    def _cmd_scope_evaluate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        target = payload.get("target")
        if not pid or not target:
            raise IPCError("INVALID_ARGUMENTS", "program_id and target are required")

        rules = self.scope_repo.list_by_program(pid)
        guard = ScopeGuard(rules)
        decision = guard.evaluate(target)
        return decision.model_dump()

    def _cmd_assets_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        assets = self.asset_repo.list_by_program(pid)
        return [a.model_dump() for a in assets]

    def _cmd_assets_observations(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        program_id = payload.get("program_id")
        asset_id = payload.get("asset_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "asset_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        asset = self.asset_repo.get_by_id(asset_id)
        if asset is None or asset.program_id != program_id:
            raise IPCError("NOT_FOUND", "Asset does not exist in the selected program")
        return [item.model_dump() for item in self.asset_repo.list_observations(asset_id)]

    def _cmd_planner_plan(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        completed = payload.get("completed_test_ids", [])
        if not isinstance(completed, list) or any(not isinstance(item, str) for item in completed):
            raise IPCError("INVALID_ARGUMENTS", "completed_test_ids must be an array of strings")
        if len(completed) > 10000:
            raise IPCError("INVALID_ARGUMENTS", "At most 10000 completed test IDs may be supplied")
        assets = self.asset_repo.list_by_program(pid)
        plan = TestPlanner().plan(
            assets,
            completed_test_ids=completed,
            include_active=bool(payload.get("include_active", True)),
        )
        return [planned_test_to_dict(item) for item in plan[:1000]]

    def _cmd_jobs_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        jobs = self.job_repo.list_by_program(pid)
        return [j.model_dump() for j in jobs]


    def _cmd_jobs_preflight(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Persist a no-network scope preflight job; this command never launches tools."""
        program_id = payload.get("program_id")
        raw_targets = payload.get("targets")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise IPCError("INVALID_ARGUMENTS", "targets must be a non-empty array")
        if len(raw_targets) > 100:
            raise IPCError("INVALID_ARGUMENTS", "At most 100 targets may be checked per preflight")
        targets = []
        seen = set()
        for target in raw_targets:
            if not isinstance(target, str) or not target.strip() or len(target) > 2048:
                raise IPCError("INVALID_ARGUMENTS", "Each target must be a non-empty string of at most 2048 characters")
            clean = target.strip()
            if any(ord(char) < 32 for char in clean):
                raise IPCError("INVALID_ARGUMENTS", "Targets must not contain control characters")
            if clean not in seen:
                targets.append(clean)
                seen.add(clean)
        if not targets:
            raise IPCError("INVALID_ARGUMENTS", "At least one unique target is required")

        rules = self.scope_repo.list_by_program(program_id)
        job = Job(
            program_id=program_id,
            job_type=JobType.SCOPE_PREFLIGHT,
            status=JobStatus.QUEUED,
            config_json={"mode": "no_network_scope_preflight", "target_count": len(targets)},
            scope_snapshot_json={"rules": [rule.model_dump() for rule in rules]},
        )
        self.job_repo.create(job)
        self.job_repo.record_event(JobEvent(
            job_id=job.id,
            level="info",
            event_type="PREFLIGHT_STARTED",
            message_safe="Scope-only preflight started; no network requests or external tools will be launched",
            details_redacted_json={"target_count": len(targets), "scope_rule_count": len(rules)},
        ))
        self.job_repo.update_status(job.id, JobStatus.VALIDATING_SCOPE)
        guard = ScopeGuard(rules)
        allowed = 0
        denied = 0
        for target in targets:
            decision = guard.evaluate(target)
            if decision.is_in_scope:
                allowed += 1
            else:
                denied += 1
                self.job_repo.record_event(JobEvent(
                    job_id=job.id,
                    level="warning",
                    event_type="SCOPE_DENIAL",
                    message_safe="A submitted target was rejected by the scope guard",
                    details_redacted_json={
                        "canonical_host": decision.canonical_host,
                        "denial_reason": decision.denial_reason or "No matching inclusion rule",
                    },
                ))
        summary = {
            "mode": "no_network_scope_preflight",
            "targets_checked": len(targets),
            "in_scope_count": allowed,
            "out_of_scope_count": denied,
            "network_requests": 0,
            "tools_launched": 0,
        }
        if allowed:
            final_status = JobStatus.COMPLETED
            error_code = None
            event_level = "info"
            event_type = "PREFLIGHT_FINISHED"
            message = "Scope preflight completed; no network activity was performed"
        else:
            final_status = JobStatus.FAILED
            error_code = "NO_IN_SCOPE_TARGETS"
            event_level = "error"
            event_type = "PREFLIGHT_DENIED"
            message = "Preflight denied: none of the submitted targets matched the program scope"
        self.job_repo.update_status(job.id, final_status, error_code=error_code, summary=summary)
        self.job_repo.record_event(JobEvent(
            job_id=job.id,
            level=event_level,
            event_type=event_type,
            message_safe=message,
            details_redacted_json=summary,
        ))
        completed = self.job_repo.get(job.id)
        if completed is None:
            raise IPCError("INTERNAL_ERROR", "Preflight job was not persisted")
        return completed.model_dump()

    def _cmd_jobs_run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a registered tool via the scope-aware engine orchestrator."""
        program_id = payload.get("program_id")
        tool_id = payload.get("tool_id")
        raw_targets = payload.get("targets")
        config = payload.get("config", {})
        if not isinstance(program_id, str) or not program_id.strip() or self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "A valid program_id is required")
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "tool_id is required")
        if not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= 50:
            raise IPCError("INVALID_ARGUMENTS", "targets must contain between 1 and 50 entries")
        if not isinstance(config, dict):
            raise IPCError("INVALID_ARGUMENTS", "config must be an object")
        stage = payload.get("stage")
        stage_tools = {
            "asset_discovery": {"builtin_osint", "subfinder", "dnsx"},
            "endpoint_discovery": {"builtin_live_auditor", "httpx", "katana"},
            "content_discovery": {"ffuf"},
            "vulnerability_checks": {"builtin_live_auditor", "nuclei"},
        }
        if stage is not None and (not isinstance(stage, str) or stage not in stage_tools):
            raise IPCError("INVALID_ARGUMENTS", "stage must be asset_discovery, endpoint_discovery, content_discovery, or vulnerability_checks")
        targets = []
        for target in raw_targets:
            if not isinstance(target, str) or not target.strip() or len(target) > 2048 or any(ord(ch) < 32 for ch in target):
                raise IPCError("INVALID_ARGUMENTS", "Invalid target value")
            if target.strip() not in targets:
                targets.append(target.strip())

        if tool_id in {"builtin_osint", "builtin_live_auditor"}:
            return self._launch_builtin_recon_job(program_id, tool_id, stage or ("asset_discovery" if tool_id == "builtin_osint" else "vulnerability_checks"), targets, config)

        from nextrace.adapters.registry import ToolRegistry
        manifest = Path(__file__).resolve().parents[3] / "config" / "tool-manifest.yaml"
        if not manifest.exists():
            manifest = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.yaml"
        registry = ToolRegistry(manifest)
        adapter = registry.adapters.get(tool_id)
        if adapter is None:
            raise IPCError("NOT_FOUND", "Tool is not registered")
        if not adapter.detect():
            raise IPCError("TOOL_NOT_INSTALLED", "Tool executable is not installed")
        job_types = {"subfinder": JobType.SUBDOMAIN_DISCOVERY, "dnsx": JobType.DNS_RESOLUTION,
                     "httpx": JobType.WEB_PROBING, "katana": JobType.CRAWL,
                     "nuclei": JobType.TEMPLATE_SCAN, "ffuf": JobType.FUZZING}
        if tool_id not in job_types:
            raise IPCError("UNSUPPORTED_TOOL", "No job type is mapped for this tool")
        if stage is not None and tool_id not in stage_tools[stage]:
            raise IPCError("INVALID_ARGUMENTS", f"Tool '{tool_id}' is not valid for stage '{stage}'")
        config = dict(config)
        config["recon_stage"] = stage or next(
            name for name, tools in stage_tools.items() if tool_id in tools
        )
        rules = self.scope_repo.list_by_program(program_id)
        job = Job(program_id=program_id, job_type=job_types[tool_id], status=JobStatus.QUEUED,
                  config_json=dict(config), scope_snapshot_json={"rules": [rule.model_dump() for rule in rules]})
        self.job_repo.create(job)
        # Do not block the single IPC reader while an adapter runs. This keeps the
        # command channel available for cancellation and status/event requests.
        job.config_json["target_snapshot"] = list(targets)
        job.config_json["tool_id"] = tool_id
        self.job_repo.update_config(job.id, job.config_json)

        return self._launch_existing_job(job, adapter, targets)

    def _launch_builtin_recon_job(
        self,
        program_id: str,
        tool_id: str,
        stage: str,
        targets: List[str],
        config: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Runs NEXTRACE's built-in Python OSINT or Live Posture Auditor asynchronously as a real Job."""
        rules = self.scope_repo.list_by_program(program_id)
        guard = ScopeGuard(rules)
        job_type = JobType.SUBDOMAIN_DISCOVERY if tool_id == "builtin_osint" else JobType.VERIFICATION
        job = Job(
            program_id=program_id,
            job_type=job_type,
            status=JobStatus.QUEUED,
            config_json={**config, "tool_id": tool_id, "recon_stage": stage, "target_snapshot": list(targets)},
            scope_snapshot_json={"rules": [r.model_dump() for r in rules]},
        )
        self.job_repo.create(job)

        def emit(level: str, event_type: str, msg: str, details: Optional[Dict[str, Any]] = None) -> None:
            ev = JobEvent(
                job_id=job.id,
                level=level,
                event_type=event_type,
                message_safe=RedactionEngine().redact_text(msg)[:400],
                details_redacted_json=details or {},
            )
            self.job_repo.record_event(ev)
            if self.event_sink:
                try:
                    self.event_sink(ev.model_dump())
                except Exception:
                    pass

        def worker() -> None:
            try:
                self.job_repo.update_status(job.id, JobStatus.RUNNING)
                emit("info", "BUILTIN_JOB_STARTED", f"Started built-in {tool_id} across {len(targets)} target(s).")
                discovered = 0
                findings_total = 0
                errors = 0
                for target in targets:
                    decision = guard.evaluate(target)
                    if not decision.is_in_scope:
                        emit("warning", "SCOPE_DENIAL", f"Skipped out-of-scope target: {decision.canonical_host}")
                        continue
                    try:
                        if tool_id == "builtin_osint":
                            store = self._get_secret_store() if (self._secret_store is not None or self.database is not None) else None
                            agg = OSINTAggregator(self.asset_repo, secret_store=store)
                            ready = [p["id"] for p in agg.list_providers() if p["ready"]]
                            res = agg.query(program_id, decision.canonical_host, guard, ready, persist=True)
                            discovered += int(res.get("persisted_count", 0))
                            emit(
                                "info",
                                "BUILTIN_OSINT_DONE",
                                f"OSINT on {decision.canonical_host}: {res.get('persisted_count', 0)} in-scope assets persisted.",
                                {"providers": ready, "persisted": res.get("persisted_count", 0)},
                            )
                        else:
                            auditor = LiveSecurityAuditor(
                                scope_guard=guard,
                                asset_repo=self.asset_repo,
                                finding_repo=self.finding_repo,
                                evidence_repo=self._get_evidence_repo(),
                                allow_private_networks=bool(config.get("allow_private_networks", False)),
                            )
                            res = auditor.audit_url(program_id, target)
                            discovered += len(res.get("discovered_paths", [])) + len(res.get("technologies", []))
                            findings_total += int(res.get("finding_count", 0))
                            emit(
                                "info",
                                "BUILTIN_AUDIT_DONE",
                                f"Live audit on {res['target_url']} (HTTP {res['status_code']}): {res['finding_count']} candidate findings, {len(res['technologies'])} tech.",
                                {"status_code": res["status_code"], "findings": res["finding_count"], "technologies": res["technologies"]},
                            )
                    except Exception as exc:
                        errors += 1
                        emit("error", "BUILTIN_TARGET_ERROR", f"Target '{target}' error: {exc}")

                summary = {
                    "tool_id": tool_id,
                    "targets_count": len(targets),
                    "discovered_count": discovered,
                    "candidate_findings": findings_total,
                    "errors": errors,
                }
                final_status = JobStatus.FAILED if (errors == len(targets) and findings_total == 0 and discovered == 0) else JobStatus.COMPLETED
                self.job_repo.update_status(job.id, final_status, summary_json=summary)
                emit("info", "BUILTIN_JOB_FINISHED", f"Built-in {tool_id} finished ({final_status.value}): {discovered} discoveries, {findings_total} candidate findings.", summary)
            except Exception as exc:
                self.job_repo.update_status(job.id, JobStatus.FAILED, error_code="BUILTIN_ERROR", summary_json={"error": str(exc)})
                emit("error", "BUILTIN_JOB_FAILED", f"Built-in {tool_id} failed: {exc}")
            finally:
                with self._job_threads_lock:
                    self._job_threads.pop(job.id, None)

        thread = threading.Thread(target=worker, daemon=True, name=f"nextrace-builtin-{job.id[:8]}")
        with self._job_threads_lock:
            self._job_threads[job.id] = thread
        thread.start()
        return job.model_dump()

    def _launch_existing_job(self, job: Job, adapter: Any, targets: List[str]) -> Dict[str, Any]:
        self.job_repo.update_status(job.id, JobStatus.QUEUED)

        def execute() -> None:
            try:
                self._orchestrator.run_adapter_job_sync(job, adapter, targets)
            finally:
                with self._job_threads_lock:
                    self._job_threads.pop(job.id, None)

        worker = threading.Thread(target=execute, name=f"nextrace-job-{job.id[:8]}", daemon=True)
        with self._job_threads_lock:
            self._job_threads[job.id] = worker
        worker.start()
        refreshed = self.job_repo.get(job.id)
        if refreshed is None:
            raise IPCError("INTERNAL_ERROR", "Job was not persisted")
        return refreshed.model_dump()

    def _cmd_jobs_resume(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        job_id = payload.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(job_id)
        if job is None:
            raise IPCError("NOT_FOUND", "Job does not exist")
        if job.status not in {JobStatus.QUEUED, JobStatus.INTERRUPTED}:
            raise IPCError("INVALID_STATE", "Only queued or interrupted jobs can be resumed")
        tool_id = job.config_json.get("tool_id")
        targets = job.config_json.get("target_snapshot")
        if not isinstance(tool_id, str) or not isinstance(targets, list) or not targets:
            raise IPCError("RESUME_UNAVAILABLE", "Job has no safe adapter and target snapshot")
        from nextrace.adapters.registry import ToolRegistry
        manifest = Path(__file__).resolve().parents[3] / "config" / "tool-manifest.yaml"
        if not manifest.exists():
            manifest = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.yaml"
        adapter = ToolRegistry(manifest).adapters.get(tool_id)
        if adapter is None or not adapter.detect():
            raise IPCError("TOOL_NOT_INSTALLED", "The original job tool is not installed")
        return self._launch_existing_job(job, adapter, [str(target) for target in targets])

    def _cmd_jobs_cancel(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        job_id = payload.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(job_id)
        if job is None:
            raise IPCError("NOT_FOUND", "Job does not exist")
        if job.status in {JobStatus.COMPLETED, JobStatus.PARTIAL, JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.INTERRUPTED}:
            return job.model_dump()
        if not self._orchestrator.request_cancel(job_id):
            self.job_repo.update_status(job_id, JobStatus.CANCELLED)
            self.job_repo.record_event(JobEvent(
                job_id=job_id,
                level="warning",
                event_type="JOB_CANCELLED",
                message_safe="Queued job cancelled before tool execution",
            ))
        cancelled = self.job_repo.get(job_id)
        if cancelled is None:
            raise IPCError("INTERNAL_ERROR", "Cancelled job could not be loaded")
        return cancelled.model_dump()
    def _cmd_jobs_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        jid = payload.get("job_id")
        if not jid:
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(jid)
        return job.model_dump() if job else None

    def _cmd_jobs_list_events(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        jid = payload.get("job_id")
        if not jid:
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        events = self.job_repo.list_events(jid)
        return [e.model_dump() for e in events]

    def _cmd_findings_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        findings = self.finding_repo.list_by_program(pid)
        return [{**f.model_dump(), "taxonomy": finding_taxonomy(f)} for f in findings]

    def _cmd_evidence_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Evidence listing is not configured")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        cur = self.database.conn.cursor()
        cur.execute(
            "SELECT id, title, evidence_type, created_at FROM evidence WHERE program_id=? ORDER BY created_at DESC LIMIT 500",
            (pid,),
        )
        return [dict(row) for row in cur.fetchall()]

    def _standards_repo(self) -> StandardsChecklistRepository:
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Standards checklist storage is not configured")
        return StandardsChecklistRepository(self.database)

    def _cmd_standards_list(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        repo = self._standards_repo()
        try:
            repo.ensure_program_catalog(pid)
            return {"items": repo.list_by_program(pid), "summary": repo.coverage_summary(pid)}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _cmd_standards_set_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, status = payload.get("program_id"), payload.get("item_id"), payload.get("status")
        note = payload.get("note", "")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, status)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and status are required")
        if not isinstance(note, str) or len(note) > 2000:
            raise IPCError("INVALID_ARGUMENTS", "note must be text no longer than 2000 characters")
        try:
            repo = self._standards_repo()
            repo.set_status(pid, item_id, status, note)
            item = repo.get_item(pid, item_id)
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error
        return item or {}

    def _cmd_standards_link_finding(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, finding_id = payload.get("program_id"), payload.get("item_id"), payload.get("finding_id")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, finding_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and finding_id are required")
        try:
            repo = self._standards_repo()
            repo.link_finding(pid, item_id, finding_id)
            return repo.get_item(pid, item_id) or {}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _cmd_standards_link_evidence(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, evidence_id = payload.get("program_id"), payload.get("item_id"), payload.get("evidence_id")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, evidence_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and evidence_id are required")
        try:
            repo = self._standards_repo()
            repo.link_evidence(pid, item_id, evidence_id)
            return repo.get_item(pid, item_id) or {}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _require_scoped_domain(self, program_id: Any, domain: Any) -> ScopeGuard:
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(domain, str) or not domain or len(domain) > 253:
            raise IPCError("INVALID_ARGUMENTS", "A domain is required")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        decision = guard.evaluate(domain)
        if not decision.is_in_scope:
            raise IPCError("SCOPE_DENIED", "Domain is not allowed by this program's current scope")
        return guard

    def _cmd_cloud_candidates(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        guard = self._require_scoped_domain(payload.get("program_id"), payload.get("domain"))
        from nextrace.cloud.candidates import suggest_cloud_candidates
        try:
            return suggest_cloud_candidates(payload["domain"], guard)
        except ValueError as error:
            raise IPCError("SCOPE_DENIED", str(error)) from error

    def _cmd_wordlists_generate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        guard = self._require_scoped_domain(payload.get("program_id"), payload.get("domain"))
        domain = payload["domain"]
        decision = guard.evaluate(domain)
        if not decision.is_in_scope or decision.canonical_host != domain:
            raise IPCError("SCOPE_DENIED", "Domain must be canonical and explicitly in program scope")
        files = payload.get("files")
        if not isinstance(files, list) or len(files) > 20:
            raise IPCError("INVALID_ARGUMENTS", "files must be an array containing at most 20 selected files")
        from nextrace.wordlists.local_generator import WordlistInputError, generate_wordlist_from_texts
        try:
            words = generate_wordlist_from_texts(files, scope=domain)
        except WordlistInputError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error
        return {"count": len(words), "words": words, "source": "user-selected local files", "network_used": False}

    def _cmd_findings_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        fid = payload.get("finding_id")
        if not fid:
            raise IPCError("INVALID_ARGUMENTS", "finding_id is required")
        finding = self.finding_repo.get(fid)
        return finding.model_dump() if finding else None

    def _cmd_findings_update_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        finding_id = payload.get("finding_id")
        raw_status = payload.get("new_status")
        review_reason = payload.get("review_reason")
        if not isinstance(finding_id, str) or not finding_id.strip() or not raw_status:
            raise IPCError("INVALID_ARGUMENTS", "finding_id and new_status are required")
        if not isinstance(review_reason, str) or not review_reason.strip():
            raise IPCError("INVALID_ARGUMENTS", "A non-empty review_reason is required")
        if len(review_reason) > 4000:
            raise IPCError("INVALID_ARGUMENTS", "review_reason must not exceed 4000 characters")
        try:
            new_status = FindingStatus(raw_status)
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Unsupported finding status") from None
        if self.evidence_repo is None:
            raise IPCError("UNAVAILABLE", "Evidence repository is required for analyst review")

        try:
            review_finding(
                finding_id,
                new_status,
                review_reason,
                finding_repo=self.finding_repo,
                evidence_repo=self.evidence_repo,
                audit_repo=self.audit_repo,
                actual_behavior=payload.get("actual_behavior"),
                expected_behavior=payload.get("expected_behavior"),
                reproduction_steps_md=payload.get("reproduction_steps_md"),
                remediation_md=payload.get("remediation_md"),
                actor=str(payload.get("actor") or "analyst"),
            )
        except ValueError as error:
            message = str(error)
            code = "NOT_FOUND" if "does not exist" in message else (
                "EVIDENCE_REQUIRED" if "evidence" in message.lower() or "reproducible steps" in message.lower()
                or "actual and expected behavior" in message.lower() else "INVALID_REVIEW"
            )
            raise IPCError(code, message) from error

        updated = self.finding_repo.get(finding_id)
        if updated is None:
            raise IPCError("INTERNAL_ERROR", "Finding disappeared after review")
        return updated.model_dump()


    def _cmd_database_backup(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Create a verified, non-overwriting backup in the engine-owned backups directory."""
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Database backup is not configured in this engine process")
        backup_dir = self.database.db_path.parent / "backups"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        destination = backup_dir / f"nextrace_backup_{timestamp}.db"
        try:
            created = self.database.backup(destination)
            return {
                "path": str(created),
                "size_bytes": created.stat().st_size,
                "encrypted": self.database.is_encrypted,
                "integrity": "ok",
            }
        except Exception as error:
            logger.exception("Database backup failed")
            raise IPCError("BACKUP_FAILED", "Database backup failed; the original database was not modified") from error

    def _cmd_settings_get(self, payload: Dict[str, Any]) -> Any:
        key = payload.get("key")
        if not key:
            raise IPCError("INVALID_ARGUMENTS", "key is required")
        return self.settings_repo.get(key, payload.get("default"))

    def _cmd_settings_set(self, payload: Dict[str, Any]) -> Dict[str, bool]:
        key = payload.get("key")
        value = payload.get("value")
        if not key:
            raise IPCError("INVALID_ARGUMENTS", "key is required")
        self.settings_repo.set(key, value)
        return {"saved": True}

    def _cmd_settings_list(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self.settings_repo.list_all()

    def _cmd_audit_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        limit = payload.get("limit", 100)
        events = self.audit_repo.list_events(limit)
        return [e.model_dump() for e in events]

    def _get_secret_store(self) -> SecretStore:
        if self._secret_store is not None:
            return self._secret_store
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Secret storage is not configured in this engine process")
        self._secret_store = SecretStore(self.database.db_path.parent)
        return self._secret_store

    def _get_evidence_repo(self) -> EvidenceRepository:
        if self.evidence_repo is not None:
            return self.evidence_repo
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Evidence storage is not configured in this engine process")
        self.evidence_repo = EvidenceRepository(self.database)
        return self.evidence_repo

    def _safe_audit(self, action: AuditEventType, entity_type: str, entity_id: str, summary: str, result: str = "success") -> None:
        try:
            self.audit_repo.log(
                AuditEvent(
                    action=action,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    result=result,
                    summary_safe=RedactionEngine().redact_text(summary)[:500],
                )
            )
        except Exception:
            logger.debug("Audit log write skipped for %s", action.value)

    def _cmd_evidence_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        title = payload.get("title")
        content = payload.get("content")
        raw_type = payload.get("evidence_type", "log_snippet")
        source_ref = payload.get("source_ref")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 160:
            raise IPCError("INVALID_ARGUMENTS", "title must be a non-empty string up to 160 characters")
        if not isinstance(content, str) or not content.strip():
            raise IPCError("INVALID_ARGUMENTS", "content must be a non-empty text payload")
        if len(content.encode("utf-8")) > 2 * 1024 * 1024:
            raise IPCError("INVALID_ARGUMENTS", "Evidence content must not exceed 2 MiB")
        try:
            evidence_type = EvidenceType(raw_type)
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Unsupported evidence_type") from None
        repo = self._get_evidence_repo()
        created = repo.create_text_evidence(
            program_id=program_id,
            evidence_type=evidence_type,
            title=title.strip(),
            raw_content=content,
            source_ref=str(source_ref)[:200] if source_ref else "manual_entry",
        )
        return created.model_dump()

    def _cmd_evidence_get_content(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        evidence_id = payload.get("evidence_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "evidence_id is required")
        repo = self._get_evidence_repo()
        item = repo.get(evidence_id)
        if item is None or item.program_id != program_id:
            raise IPCError("NOT_FOUND", "Evidence item does not exist in the selected program")
        content = repo.read_content(evidence_id)
        return {
            **item.model_dump(),
            "content": content if content is not None else "",
        }

    def _cmd_findings_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        title = payload.get("title")
        category = payload.get("category")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 300:
            raise IPCError("INVALID_ARGUMENTS", "title must be a non-empty string up to 300 characters")
        if not isinstance(category, str) or not category.strip() or len(category.strip()) > 100:
            raise IPCError("INVALID_ARGUMENTS", "category must be a non-empty string up to 100 characters")
        try:
            severity = Severity(payload.get("severity", "unrated"))
            confidence = Confidence(payload.get("confidence", "medium"))
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Invalid severity or confidence value") from None

        asset_id = payload.get("asset_id") or None
        if asset_id is not None:
            asset = self.asset_repo.get_by_id(str(asset_id))
            if asset is None or asset.program_id != program_id:
                raise IPCError("NOT_FOUND", "Referenced asset does not belong to the selected program")

        raw_evidence_ids = payload.get("evidence_ids") or []
        if not isinstance(raw_evidence_ids, list) or len(raw_evidence_ids) > 50:
            raise IPCError("INVALID_ARGUMENTS", "evidence_ids must be an array of at most 50 IDs")
        evidence_ids: List[str] = []
        if raw_evidence_ids:
            ev_repo = self._get_evidence_repo()
            for eid in raw_evidence_ids:
                if not isinstance(eid, str) or not eid.strip():
                    raise IPCError("INVALID_ARGUMENTS", "Each evidence_id must be a non-empty string")
                item = ev_repo.get(eid)
                if item is None or item.program_id != program_id:
                    raise IPCError("NOT_FOUND", f"Evidence '{eid}' does not exist in the selected program")
                if eid not in evidence_ids:
                    evidence_ids.append(eid)

        redactor = RedactionEngine()

        def clean_opt(name: str, limit: int = 8000) -> Optional[str]:
            val = payload.get(name)
            if val is None:
                return None
            if not isinstance(val, str):
                raise IPCError("INVALID_ARGUMENTS", f"{name} must be a string")
            text = val.strip()
            if not text:
                return None
            if len(text) > limit:
                raise IPCError("INVALID_ARGUMENTS", f"{name} must not exceed {limit} characters")
            return redactor.redact_text(text)

        # New findings always enter unverified; explicit human review + evidence are required for verification.
        finding = Finding(
            program_id=program_id,
            asset_id=asset_id,
            title=redactor.redact_text(title.strip()),
            category=category.strip(),
            severity=severity,
            confidence=confidence,
            status=FindingStatus.NEEDS_REVIEW if evidence_ids else FindingStatus.CANDIDATE,
            impact=clean_opt("impact"),
            actual_behavior=clean_opt("actual_behavior"),
            expected_behavior=clean_opt("expected_behavior"),
            reproduction_steps_md=clean_opt("reproduction_steps_md"),
            remediation_md=clean_opt("remediation_md"),
            evidence_ids=evidence_ids,
        )
        existing = self.finding_repo.list_by_program(program_id)
        created = self.finding_repo.create(finding)
        duplicates = DuplicateDetector().find_duplicates(created, existing)
        self._safe_audit(
            AuditEventType.FINDING_CREATED,
            "finding",
            created.id,
            f"Recorded candidate finding '{created.title[:80]}' ({created.severity.value})",
        )
        return {
            **created.model_dump(),
            "taxonomy": finding_taxonomy(created),
            "potential_duplicates": [d.model_dump() for d in duplicates],
        }

    def _cmd_findings_link_evidence(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        finding_id = payload.get("finding_id")
        evidence_id = payload.get("evidence_id")
        if not all(isinstance(v, str) and v.strip() for v in (program_id, finding_id, evidence_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, finding_id, and evidence_id are required")
        finding = self.finding_repo.get(finding_id)
        if finding is None or finding.program_id != program_id:
            raise IPCError("NOT_FOUND", "Finding does not exist in the selected program")
        ev_repo = self._get_evidence_repo()
        evidence = ev_repo.get(evidence_id)
        if evidence is None or evidence.program_id != program_id:
            raise IPCError("NOT_FOUND", "Evidence does not exist in the selected program")
        self.finding_repo.link_evidence(finding_id, evidence_id)
        updated = self.finding_repo.get(finding_id)
        if updated is None:
            raise IPCError("INTERNAL_ERROR", "Finding could not be reloaded after linking evidence")
        return {**updated.model_dump(), "taxonomy": finding_taxonomy(updated)}

    def _cmd_findings_duplicates(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        program_id = payload.get("program_id")
        finding_id = payload.get("finding_id")
        if not all(isinstance(v, str) and v.strip() for v in (program_id, finding_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id and finding_id are required")
        finding = self.finding_repo.get(finding_id)
        if finding is None or finding.program_id != program_id:
            raise IPCError("NOT_FOUND", "Finding does not exist in the selected program")
        candidates = self.finding_repo.list_by_program(program_id)
        return [d.model_dump() for d in DuplicateDetector().find_duplicates(finding, candidates)]

    def _cmd_imports_har(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        content = payload.get("content")
        filename = str(payload.get("filename") or "import.har").strip()[:120]
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(content, str) or not content.strip():
            raise IPCError("INVALID_ARGUMENTS", "HAR content is required")
        rules = self.scope_repo.list_by_program(program_id)
        guard = ScopeGuard(rules)
        importer = HarImporter(self.asset_repo)
        try:
            exchanges = importer.import_content(
                content,
                program_id,
                guard,
                source_name=filename,
                max_bytes=MAX_HAR_INLINE_BYTES,
            )
        except HarImportError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        assets = self.asset_repo.list_by_program(program_id)
        in_scope = sum(1 for a in assets if a.scope_status.value == "in_scope")
        out_scope = sum(1 for a in assets if a.scope_status.value == "out_of_scope")
        self._safe_audit(
            AuditEventType.ASSET_DISCOVERED,
            "program",
            program_id,
            f"Imported HAR '{filename}' ({len(exchanges)} exchanges; no live requests replayed)",
        )
        return {
            "imported_exchanges": len(exchanges),
            "persisted_assets": len(assets),
            "in_scope_assets": in_scope,
            "out_of_scope_assets": out_scope,
            "network_used": False,
        }

    def _cmd_imports_openapi(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        content = payload.get("content")
        filename = str(payload.get("filename") or "openapi.json").strip()[:120]
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(content, str) or not content.strip():
            raise IPCError("INVALID_ARGUMENTS", "OpenAPI content is required")
        rules = self.scope_repo.list_by_program(program_id)
        guard = ScopeGuard(rules)
        importer = OpenAPIImporter(self.asset_repo)
        try:
            created = importer.import_content(
                content,
                program_id,
                guard,
                source_name=filename,
                max_bytes=MAX_OPENAPI_INLINE_BYTES,
            )
        except OpenAPIImportError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        in_scope = sum(1 for a in created if a.scope_status.value == "in_scope")
        out_scope = sum(1 for a in created if a.scope_status.value == "out_of_scope")
        self._safe_audit(
            AuditEventType.ASSET_DISCOVERED,
            "program",
            program_id,
            f"Imported OpenAPI '{filename}' ({len(created)} endpoint assets; offline only)",
        )
        return {
            "imported_endpoints": len(created),
            "in_scope_endpoints": in_scope,
            "out_of_scope_endpoints": out_scope,
            "network_used": False,
        }

    def _cmd_assets_diff(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        since_iso = payload.get("since_iso")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        assets = self.asset_repo.list_by_program(program_id)
        if isinstance(since_iso, str) and since_iso.strip():
            cutoff = since_iso.strip()
            prior = [a for a in assets if a.first_seen_at < cutoff]
            current = list(assets)
        else:
            # Default window: compare older assets against assets seen in the latest 24h
            prior = [a for a in assets if a.first_seen_at != a.last_seen_at]
            current = list(assets)
        diff = calculate_asset_diff(prior, current)
        return diff.model_dump()

    def _cmd_reports_generate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        fmt = str(payload.get("format") or "markdown").strip().lower()
        verified_only = bool(payload.get("verified_only", False))
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if fmt not in {"markdown", "html", "json", "csv", "sarif"}:
            raise IPCError("INVALID_ARGUMENTS", "format must be markdown, html, json, csv, or sarif")
        assets = self.asset_repo.list_by_program(program_id)
        findings = self.finding_repo.list_by_program(program_id)
        if verified_only:
            findings = [f for f in findings if f.status == FindingStatus.VERIFIED]
        evidence_items = self._get_evidence_repo().list_by_program(program_id) if self.database is not None or self.evidence_repo is not None else []
        generator = ReportGenerator()
        if fmt == "markdown":
            content, ext, mime = generator.generate_markdown(program, findings, assets, evidence_items), "md", "text/markdown"
        elif fmt == "html":
            content, ext, mime = generator.generate_html(program, findings, assets, evidence_items), "html", "text/html"
        elif fmt == "json":
            content, ext, mime = generator.generate_json(program, findings, assets, evidence_items), "json", "application/json"
        elif fmt == "csv":
            content, ext, mime = generator.generate_csv(findings), "csv", "text/csv"
        else:
            content, ext, mime = generator.generate_sarif(findings), "sarif", "application/json"
        safe_prog = re.sub(r"[^A-Za-z0-9_-]+", "_", program.name).strip("_") or "Assessment"
        filename = f"NEXTRACE_Report_{safe_prog}.{ext}"
        self._safe_audit(
            AuditEventType.REPORT_EXPORTED,
            "program",
            program_id,
            f"Generated {fmt.upper()} report with {len(findings)} findings and {len(assets)} assets",
        )
        return {
            "format": fmt,
            "filename": filename,
            "mime_type": mime,
            "content": content,
            "counts": {
                "assets": len(assets),
                "findings": len(findings),
                "verified": sum(1 for f in findings if f.status == FindingStatus.VERIFIED),
                "evidence": len(evidence_items),
            },
        }

    def _cmd_storage_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        sqlcipher_available = importlib.util.find_spec("sqlcipher3") is not None
        keyring_available = importlib.util.find_spec("keyring") is not None
        if self.database is None:
            return {
                "configured": False,
                "encrypted": False,
                "sqlcipher_available": sqlcipher_available,
                "keyring_available": keyring_available,
            }
        return {
            "configured": True,
            "db_path": str(self.database.db_path),
            "encrypted": self.database.is_encrypted,
            "sqlcipher_available": sqlcipher_available,
            "keyring_available": keyring_available,
        }

    def _cmd_ai_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        store = self._get_secret_store()
        has_key = bool(store.get_secret("gemini", "api_key"))
        model_id = str(self.settings_repo.get("ai.model_id", "gemini-2.5-flash"))
        offline_mode = bool(self.settings_repo.get("ai.offline_mode", not has_key))
        return {
            "configured": has_key,
            "key_storage": store.key_storage,
            "model_id": model_id,
            "offline_mode": offline_mode or (not has_key),
        }

    def _cmd_ai_configure(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        store = self._get_secret_store()
        clear_key = bool(payload.get("clear_key", False))
        api_key = payload.get("api_key")
        model_id = payload.get("model_id")
        offline_mode = payload.get("offline_mode")

        if clear_key:
            store.delete_secret("gemini", "api_key")
        elif api_key is not None:
            if not isinstance(api_key, str) or not api_key.strip() or len(api_key.strip()) > 512:
                raise IPCError("INVALID_ARGUMENTS", "api_key must be a non-empty string")
            store.store_secret("gemini", "api_key", api_key.strip())

        if model_id is not None:
            if not isinstance(model_id, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{2,64}", model_id.strip()):
                raise IPCError("INVALID_ARGUMENTS", "Invalid model_id format")
            self.settings_repo.set("ai.model_id", model_id.strip())

        if offline_mode is not None:
            self.settings_repo.set("ai.offline_mode", bool(offline_mode))

        return self._cmd_ai_status({})

    def _cmd_ai_test_connection(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        store = self._get_secret_store()
        model_id = str(self.settings_repo.get("ai.model_id", "gemini-2.5-flash"))
        if bool(self.settings_repo.get("ai.offline_mode", False)):
            return {"ok": False, "message": "Offline mode is enabled; disable offline mode to test Gemini connectivity."}
        provider = self._ai_provider_factory(store, model_id)
        ok, message = provider.test_connection()
        return {"ok": ok, "message": RedactionEngine().redact_text(message)}

    def _build_ai_context(self, payload: Dict[str, Any]) -> tuple[AnalysisType, str, List[Dict[str, Any]], List[str], Optional[str]]:
        program_id = payload.get("program_id")
        raw_type = payload.get("analysis_type", "target_overview")
        finding_id = payload.get("finding_id")
        user_notes = payload.get("user_notes")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        try:
            analysis_type = AnalysisType(raw_type)
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Unsupported analysis_type") from None
        if user_notes is not None and (not isinstance(user_notes, str) or len(user_notes) > 2000):
            raise IPCError("INVALID_ARGUMENTS", "user_notes must be a string up to 2000 characters")

        assets = self.asset_repo.list_by_program(program_id)[:25]
        findings = self.finding_repo.list_by_program(program_id)
        selected_findings = [f for f in findings if f.id == finding_id] if finding_id else findings[:10]
        if finding_id and not selected_findings:
            raise IPCError("NOT_FOUND", "Selected finding does not exist in this program")

        ev_repo = self._get_evidence_repo()
        evidence_items = ev_repo.list_by_program(program_id, limit=20)
        evidence_snippets: List[Dict[str, Any]] = []
        available_ids: List[str] = []
        for item in evidence_items:
            available_ids.append(item.id)
            snippet = (ev_repo.read_content(item.id, max_bytes=4096) or "")[:1200]
            evidence_snippets.append({
                "evidence_id": item.id,
                "type": item.evidence_type.value,
                "title": item.title,
                "excerpt": snippet,
            })

        summary_lines = [
            f"Program: {program.name}",
            f"Recorded assets (sample): {', '.join(a.canonical_value for a in assets[:15]) or 'none'}",
            f"Recorded findings: {', '.join(f'{f.title} [{f.severity.value}/{f.status.value}]' for f in selected_findings) or 'none'}",
        ]
        return analysis_type, "\n".join(summary_lines), evidence_snippets, available_ids, user_notes

    def _cmd_ai_preview(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        analysis_type, target_summary, snippets, available_ids, user_notes = self._build_ai_context(payload)
        preview = ConsentPipeline().generate_preview(
            analysis_type=analysis_type,
            target_summary=target_summary,
            evidence_snippets=snippets,
            available_evidence_ids=available_ids,
            user_notes=user_notes,
        )
        return preview.model_dump()

    def _cmd_ai_analyze(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if payload.get("consent_granted") is not True:
            raise IPCError("CONSENT_REQUIRED", "Explicit user consent_granted=true is required before dispatching AI requests")
        if bool(self.settings_repo.get("ai.offline_mode", False)):
            raise IPCError("OFFLINE_MODE", "AI analysis is disabled while offline mode is active")
        analysis_type, target_summary, snippets, available_ids, user_notes = self._build_ai_context(payload)
        pipeline = ConsentPipeline()
        preview = pipeline.generate_preview(
            analysis_type=analysis_type,
            target_summary=target_summary,
            evidence_snippets=snippets,
            available_evidence_ids=available_ids,
            user_notes=user_notes,
        )
        preview.user_consent_granted = True
        request = pipeline.build_authorized_request(preview, user_notes=user_notes)
        store = self._get_secret_store()
        model_id = str(self.settings_repo.get("ai.model_id", "gemini-2.5-flash"))
        provider = self._ai_provider_factory(store, model_id)
        try:
            output = provider.analyze(request)
        except Exception as err:
            raise IPCError("AI_ERROR", RedactionEngine().redact_text(str(err))) from err
        self._safe_audit(
            AuditEventType.AI_ANALYSIS_REQUESTED,
            "program",
            str(payload.get("program_id")),
            f"Completed consent-gated AI analysis ({analysis_type.value}) with {len(available_ids)} evidence refs",
        )
        return output.model_dump()

    # Stage 10 — Multi-Source OSINT, Offline Analyzers, Replay Lab, Surface Graph, Multi-Importers, CVE/KEV, Egress
    def _cmd_osint_providers(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        store = self._get_secret_store() if (self._secret_store is not None or self.database is not None) else None
        return OSINTAggregator(self.asset_repo, secret_store=store).list_providers()

    def _cmd_osint_configure_key(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        provider_id = payload.get("provider_id")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "provider_id is required")
        store = self._get_secret_store()
        agg = OSINTAggregator(self.asset_repo, secret_store=store)
        try:
            return agg.configure_key(
                provider_id.strip().lower(),
                api_key=payload.get("api_key"),
                clear=bool(payload.get("clear", False)),
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_osint_query(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        domain = payload.get("domain")
        providers = payload.get("providers") or []
        guard = self._require_scoped_domain(program_id, domain)
        if not isinstance(providers, list) or not 1 <= len(providers) <= 9:
            raise IPCError("INVALID_ARGUMENTS", "providers must be a non-empty list of provider IDs")
        store = self._get_secret_store() if (self._secret_store is not None or self.database is not None) else None
        agg = OSINTAggregator(self.asset_repo, secret_store=store)
        try:
            result = agg.query(
                program_id=str(program_id),
                domain=str(domain).strip().lower(),
                scope_guard=guard,
                provider_ids=providers,
                persist=bool(payload.get("persist", True)),
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        self._safe_audit(
            AuditEventType.ASSET_DISCOVERED,
            "program",
            str(program_id),
            f"Passive OSINT query on {domain} across {len(providers)} provider(s): {result['persisted_count']} persisted, {result['rejected_out_of_scope']} out-of-scope rejected",
        )
        return result

    def _cmd_analysis_js_offline(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        files = payload.get("files")
        persist_assets = bool(payload.get("persist_assets", False))
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return analyze_js_bundles(
                files=files,
                program_id=str(program_id) if program_id else None,
                asset_repo=self.asset_repo if persist_assets else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                persist_assets=persist_assets,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_har_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        content = payload.get("content")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return audit_har_passive(
                har_content=content,
                program_id=str(program_id) if program_id else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_tech_fingerprint(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        content = payload.get("content")
        persist = bool(payload.get("persist", True))
        try:
            return fingerprint_from_har(
                har_content=str(content or ""),
                program_id=str(program_id) if program_id else None,
                asset_repo=self.asset_repo if (persist and program_id) else None,
                persist=persist and bool(program_id),
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_lab_auth_compare(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        rules = self.scope_repo.list_by_program(program_id)
        guard = ScopeGuard(rules)
        save_evidence = bool(payload.get("save_evidence", False))
        allow_private = bool(payload.get("allow_private_networks", False))
        ev_repo = self._get_evidence_repo() if save_evidence else None
        lab = ScopedReplayLab(guard, evidence_repo=ev_repo, allow_private_networks=allow_private)
        try:
            result = lab.compare_identities(
                program_id=program_id,
                url=str(payload.get("url") or ""),
                method=str(payload.get("method") or "GET"),
                identities=payload.get("identities") or [],
                body=payload.get("body"),
                save_evidence=save_evidence,
            )
        except ScopeDenialError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        except Exception as err:
            raise IPCError("REPLAY_FAILED", RedactionEngine().redact_text(str(err))) from err
        return result

    def _cmd_graph_surface(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        assets = self.asset_repo.list_by_program(program_id)
        findings = self.finding_repo.list_by_program(program_id)
        evidence_items = self._get_evidence_repo().list_by_program(program_id) if (self.database is not None or self.evidence_repo is not None) else []
        return build_attack_surface_graph(program, assets, findings, evidence_items)

    def _cmd_imports_multi(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        fmt = str(payload.get("format") or "")
        filename = str(payload.get("filename") or "import").strip()[:120]
        content = payload.get("content")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        rules = self.scope_repo.list_by_program(program_id)
        guard = ScopeGuard(rules)
        importer = MultiFormatImporter(self.asset_repo)
        try:
            result = importer.import_content(fmt, str(content or ""), program_id, guard, filename=filename)
        except MultiImportError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        self._safe_audit(
            AuditEventType.ASSET_DISCOVERED,
            "program",
            program_id,
            f"Multi-format import ({result['format']} '{filename}'): {result['persisted_assets']} assets ({result['in_scope']} in-scope)",
        )
        return result

    def _cmd_intel_match_cves(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        assets = []
        if program_id:
            if self.program_repo.get(str(program_id)) is None:
                raise IPCError("NOT_FOUND", "Program does not exist")
            assets = self.asset_repo.list_by_program(str(program_id))
        manifest_type = payload.get("manifest_type")
        manifest_content = payload.get("manifest_content")
        custom_advisories = payload.get("custom_advisories")
        try:
            return match_local_cves(
                assets=assets,
                manifest_type=str(manifest_type) if manifest_type else None,
                manifest_content=str(manifest_content) if manifest_content else None,
                custom_advisories=custom_advisories if isinstance(custom_advisories, list) else None,
            )
        except (ValueError, Exception) as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_egress_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return NetworkEgressPolicy().status_summary()

    def _cmd_pipeline_run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        target = payload.get("target")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(target, str) or not target.strip() or len(target.strip()) > 253:
            raise IPCError("INVALID_ARGUMENTS", "A valid in-scope target domain or host is required")
        providers = payload.get("osint_providers")
        if providers is not None and (not isinstance(providers, list) or any(not isinstance(p, str) for p in providers)):
            raise IPCError("INVALID_ARGUMENTS", "osint_providers must be an array of provider IDs")
        store = self._get_secret_store() if (self._secret_store is not None or self.database is not None) else None
        ev_repo = self._get_evidence_repo() if (self.database is not None or self.evidence_repo is not None) else None
        pipeline = SmartAssessmentPipeline(
            scope_repo=self.scope_repo,
            asset_repo=self.asset_repo,
            job_repo=self.job_repo,
            finding_repo=self.finding_repo,
            evidence_repo=ev_repo,
            secret_store=store,
            event_sink=self.event_sink,
        )
        try:
            include_active = bool(
                payload.get("include_active", False)
                or payload.get("run_live_audit", False)
                or payload.get("mode") == "full_authorized"
            )
            result = pipeline.run(
                program,
                target.strip(),
                osint_providers=[] if payload.get("run_osint") is False else providers,
                include_active=include_active,
                active_approved=bool(payload.get("active_approved", False)),
                run_subfinder=bool(payload.get("run_subfinder", True)),
                allow_private_networks=bool(payload.get("allow_private_networks", False)),
                use_live_osv=bool(payload.get("use_live_osv", False)),
            )
        except PermissionError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        self._safe_audit(
            AuditEventType.JOB_COMPLETED,
            "job",
            result["job_id"],
            f"Completed Smart Assessment Pipeline on '{result['target']}' ({result['intelligence']['counts']['in_scope_assets']} in-scope assets)",
        )
        return result

    def _cmd_pipeline_run_async(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Launches SmartAssessmentPipeline in a background thread and streams live stage events over SSE."""
        program_id = payload.get("program_id")
        target = payload.get("target")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(target, str) or not target.strip() or len(target.strip()) > 253:
            raise IPCError("INVALID_ARGUMENTS", "A valid in-scope target domain or host is required")

        # Validate scope synchronously so out-of-scope errors return immediately
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        decision = guard.evaluate(target.strip())
        if not decision.is_in_scope:
            raise IPCError("SCOPE_DENIED", f"Target '{target.strip()}' is outside program scope: {decision.denial_reason or 'No matching include rule'}")

        providers = payload.get("osint_providers")
        store = self._get_secret_store() if (self._secret_store is not None or self.database is not None) else None
        ev_repo = self._get_evidence_repo() if (self.database is not None or self.evidence_repo is not None) else None
        include_active = bool(
            payload.get("include_active", False)
            or payload.get("run_live_audit", False)
            or payload.get("mode") == "full_authorized"
        )

        def worker() -> None:
            try:
                pipeline = SmartAssessmentPipeline(
                    scope_repo=self.scope_repo,
                    asset_repo=self.asset_repo,
                    job_repo=self.job_repo,
                    finding_repo=self.finding_repo,
                    evidence_repo=ev_repo,
                    secret_store=store,
                    event_sink=self.event_sink,
                )
                result = pipeline.run(
                    program,
                    target.strip(),
                    osint_providers=[] if payload.get("run_osint") is False else providers,
                    include_active=include_active,
                    active_approved=bool(payload.get("active_approved", False)),
                    run_subfinder=bool(payload.get("run_subfinder", True)),
                    allow_private_networks=bool(payload.get("allow_private_networks", False)),
                    use_live_osv=bool(payload.get("use_live_osv", False)),
                )
                if self.event_sink:
                    self.event_sink({
                        "job_id": result["job_id"],
                        "level": "info",
                        "event_type": "PIPELINE_FINISHED",
                        "message_safe": f"Smart Assessment Pipeline completed for {result['target']}",
                        "details_redacted_json": result,
                    })
            except Exception as exc:
                if self.event_sink:
                    self.event_sink({
                        "job_id": "pipeline",
                        "level": "error",
                        "event_type": "PIPELINE_FAILED",
                        "message_safe": RedactionEngine().redact_text(str(exc)),
                        "details_redacted_json": {"error": RedactionEngine().redact_text(str(exc))},
                    })

        threading.Thread(target=worker, daemon=True, name="nextrace-pipeline-async").start()
        return {"started": True, "target": decision.canonical_host, "program_id": program_id}

    def _cmd_pipeline_summary(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        program = self.program_repo.get(program_id)
        if program is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        assets = self.asset_repo.list_by_program(program_id)
        findings = self.finding_repo.list_by_program(program_id)
        evidence_items = self._get_evidence_repo().list_by_program(program_id) if (self.database is not None or self.evidence_repo is not None) else []
        return score_and_prioritize_program(program, assets, findings, evidence_items)

    def _cmd_audit_live_posture(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        target_url = payload.get("url")
        if payload.get("active_approved") is not True:
            raise IPCError("APPROVAL_REQUIRED", "Explicit active_approved=true is required for live security posture audits")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(target_url, str) or not target_url.strip():
            raise IPCError("INVALID_ARGUMENTS", "url is required")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        auditor = LiveSecurityAuditor(
            scope_guard=guard,
            asset_repo=self.asset_repo,
            finding_repo=self.finding_repo,
            evidence_repo=self._get_evidence_repo(),
            allow_private_networks=bool(payload.get("allow_private_networks", False)),
        )
        try:
            result = auditor.audit_url(
                program_id,
                target_url.strip(),
                probe_metadata_paths=bool(payload.get("probe_metadata_paths", True)),
                analyze_scripts=bool(payload.get("analyze_scripts", True)),
            )
        except ScopeDenialError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err
        except Exception as err:
            raise IPCError("AUDIT_FAILED", RedactionEngine().redact_text(str(err))) from err
        self._safe_audit(
            AuditEventType.JOB_COMPLETED,
            "program",
            program_id,
            f"Live scoped posture audit on {result['canonical_host']}: {result['finding_count']} candidate findings",
        )
        return result

    def _cmd_lab_auth_matrix_batch(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        endpoints = payload.get("endpoints")
        if not endpoints and isinstance(payload.get("urls"), list):
            default_method = str(payload.get("method") or "GET").upper()
            endpoints = [
                {"method": default_method, "url": str(u).strip()}
                for u in payload["urls"]
                if isinstance(u, str) and str(u).strip()
            ]
        if not endpoints:
            # Auto-collect up to 15 in-scope HTTP(S) URLs from program assets
            assets = self.asset_repo.list_by_program(program_id)
            endpoints = [
                {"method": "GET", "url": a.canonical_value}
                for a in assets
                if a.scope_status.value == "in_scope" and a.canonical_value.startswith(("http://", "https://"))
            ][:15]
        if not endpoints:
            raise IPCError("INVALID_ARGUMENTS", "No in-scope HTTP(S) endpoints supplied or recorded for this program")
        lab = ScopedReplayLab(
            guard,
            evidence_repo=self._get_evidence_repo(),
            finding_repo=self.finding_repo,
            allow_private_networks=bool(payload.get("allow_private_networks", False)),
        )
        try:
            return lab.compare_batch(
                program_id=program_id,
                endpoints=endpoints,
                identities=payload.get("identities") or [],
                create_candidates=bool(payload.get("create_candidates", True)),
                delay_seconds=0.15,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        except Exception as err:
            raise IPCError("REPLAY_FAILED", RedactionEngine().redact_text(str(err))) from err

    def _cmd_intel_sync_osv_kev(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        assets = []
        if program_id:
            if self.program_repo.get(str(program_id)) is None:
                raise IPCError("NOT_FOUND", "Program does not exist")
            assets = self.asset_repo.list_by_program(str(program_id))
        manifest_type = payload.get("manifest_type")
        manifest_content = payload.get("manifest_content")
        try:
            return query_live_osv_and_kev(
                assets=assets,
                manifest_type=str(manifest_type) if manifest_type else None,
                manifest_content=str(manifest_content) if manifest_content else None,
            )
        except Exception as err:
            raise IPCError("INTEL_ERROR", RedactionEngine().redact_text(str(err))) from err

    def _cmd_analysis_jwt_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        raw_text = str(payload.get("content") or "")
        if not raw_text.strip():
            raise IPCError("INVALID_ARGUMENTS", "content containing one or more JWTs is required")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        return analyze_jwts(
            raw_text=raw_text,
            program_id=str(program_id) if program_id else None,
            finding_repo=self.finding_repo if create_candidates else None,
            evidence_repo=ev_repo,
            create_candidates=create_candidates,
        )

    def _cmd_analysis_api_deep_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        raw_content = str(payload.get("content") or "")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return audit_api_schema_deep(
                raw_content=raw_content,
                program_id=str(program_id) if program_id else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_attack_chains(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        assets = self.asset_repo.list_by_program(program_id)
        findings = self.finding_repo.list_by_program(program_id)
        return synthesize_attack_chains(assets, findings)

    def _cmd_analysis_cname_takeover(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        records = payload.get("records")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(records, list) or len(records) > 500:
            raise IPCError("INVALID_ARGUMENTS", "records must be a list of up to 500 {host, cname} objects")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        candidates = inspect_cname_takeover_candidates(records, guard)
        return {"count": len(candidates), "candidates": candidates, "network_used": False}

    def _cmd_audit_tls_posture(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        host = payload.get("host")
        port = int(payload.get("port") or 443)
        if payload.get("active_approved") is not True:
            raise IPCError("APPROVAL_REQUIRED", "Explicit active_approved=true is required for live TLS inspection")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(host, str) or not host.strip():
            raise IPCError("INVALID_ARGUMENTS", "host is required")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        try:
            return audit_tls_posture(
                program_id=program_id,
                host=host.strip(),
                scope_guard=guard,
                port=port,
                finding_repo=self.finding_repo,
                evidence_repo=self._get_evidence_repo(),
                create_candidates=bool(payload.get("create_candidates", True)),
            )
        except ScopeDenialError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err
        except Exception as err:
            raise IPCError("TLS_AUDIT_FAILED", RedactionEngine().redact_text(str(err))) from err

    def _cmd_analysis_sast_offline(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return analyze_source_sast(
                files=payload.get("files") or [],
                program_id=str(program_id) if program_id else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_iac_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return audit_iac_files(
                files=payload.get("files") or [],
                program_id=str(program_id) if program_id else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_oauth_logic_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        create_candidates = bool(payload.get("create_candidates", False))
        ev_repo = self._get_evidence_repo() if create_candidates else None
        try:
            return audit_oauth_and_business_logic_har(
                har_content=str(payload.get("content") or ""),
                program_id=str(program_id) if program_id else None,
                finding_repo=self.finding_repo if create_candidates else None,
                evidence_repo=ev_repo,
                create_candidates=create_candidates,
            )
        except ValueError as err:
            raise IPCError("INVALID_ARGUMENTS", str(err)) from err

    def _cmd_analysis_csp_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return audit_csp_policy(str(payload.get("csp_header") or ""))

    def _cmd_analysis_cloud_iam_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        content = str(payload.get("content") or "")
        if not content.strip():
            raise IPCError("INVALID_ARGUMENTS", "content is required")
        filename = str(payload.get("filename") or "policy.json")
        persist = bool(payload.get("create_candidates", False))
        return audit_cloud_iam_config(
            content=content,
            filename=filename,
            program_id=str(program_id) if program_id else None,
            finding_repo=self.finding_repo if persist else None,
            evidence_repo=self._get_evidence_repo() if persist else None,
            persist_findings=persist,
        )

    def _cmd_analysis_cicd_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        content = str(payload.get("content") or "")
        if not content.strip():
            raise IPCError("INVALID_ARGUMENTS", "content is required")
        filename = str(payload.get("filename") or ".github/workflows/ci.yml")
        persist = bool(payload.get("create_candidates", False))
        return audit_cicd_config(
            content=content,
            filename=filename,
            program_id=str(program_id) if program_id else None,
            finding_repo=self.finding_repo if persist else None,
            evidence_repo=self._get_evidence_repo() if persist else None,
            persist_findings=persist,
        )

    def _cmd_analysis_web_surface_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        import json as _json

        program_id = payload.get("program_id")
        if program_id is not None and self.program_repo.get(str(program_id)) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        raw = payload.get("content")
        if isinstance(raw, str):
            try:
                har_data = _json.loads(raw)
            except ValueError as err:
                raise IPCError("INVALID_ARGUMENTS", f"Invalid HAR JSON: {err}") from err
        elif isinstance(raw, dict):
            har_data = raw
        else:
            raise IPCError("INVALID_ARGUMENTS", "HAR JSON content is required")
        persist = bool(payload.get("create_candidates", False))
        return audit_har_web_surface(
            har_data=har_data,
            program_id=str(program_id) if program_id else None,
            finding_repo=self.finding_repo if persist else None,
            evidence_repo=self._get_evidence_repo() if persist else None,
            persist_findings=persist,
        )

    def _cmd_analysis_dns_email_audit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        domain = str(payload.get("domain") or "").strip()
        if not domain:
            raise IPCError("INVALID_ARGUMENTS", "domain is required")
        guard = None
        if program_id is not None:
            if self.program_repo.get(str(program_id)) is None:
                raise IPCError("NOT_FOUND", "Program does not exist")
            guard = ScopeGuard(self.scope_repo.list_by_program(str(program_id)))
        persist = bool(payload.get("create_candidates", False))
        try:
            return audit_dns_email_posture(
                domain=domain,
                program_id=str(program_id) if program_id else None,
                scope_guard=guard,
                finding_repo=self.finding_repo if persist else None,
                evidence_repo=self._get_evidence_repo() if persist else None,
                create_candidates=persist,
            )
        except PermissionError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err

    def _cmd_osint_ip_asn_intel(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        target = str(payload.get("target") or "").strip()
        if not target:
            raise IPCError("INVALID_ARGUMENTS", "target is required")
        guard = None
        if program_id is not None:
            if self.program_repo.get(str(program_id)) is None:
                raise IPCError("NOT_FOUND", "Program does not exist")
            guard = ScopeGuard(self.scope_repo.list_by_program(str(program_id)))
        try:
            return enrich_dns_and_asn(
                target=target,
                program_id=str(program_id) if program_id else None,
                scope_guard=guard,
                asset_repo=self.asset_repo if program_id else None,
                persist=bool(payload.get("persist", True)) and bool(program_id),
            )
        except PermissionError as err:
            raise IPCError("SCOPE_DENIED", str(err)) from err

    def _cmd_analysis_param_discovery(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        program_id = payload.get("program_id")
        assets = []
        if program_id is not None:
            if self.program_repo.get(str(program_id)) is None:
                raise IPCError("NOT_FOUND", "Program does not exist")
            assets = self.asset_repo.list_by_program(str(program_id))
        extra_urls = payload.get("urls") or []
        if not isinstance(extra_urls, list):
            raise IPCError("INVALID_ARGUMENTS", "urls must be an array of strings")
        return discover_parameters_from_assets(assets, [str(u) for u in extra_urls[:500]])

    def _cmd_findings_cvss(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        vector = payload.get("vector")
        if isinstance(vector, str) and vector.strip():
            try:
                return calculate_cvss_v31(vector)
            except ValueError as err:
                raise IPCError("INVALID_ARGUMENTS", str(err)) from err
        category = str(payload.get("category") or "")
        severity = str(payload.get("severity") or "medium")
        return estimate_cvss_for_finding(category, severity)
