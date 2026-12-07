import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from nextrace.adapters.base import ToolAdapter
from nextrace.domain.enums import AssetType, Confidence, FindingStatus, JobStatus, Severity
from nextrace.domain.models import Asset, AssetObservation, Finding, Job, JobEvent
from nextrace.scope.guard import ScopeGuard
from nextrace.security.egress import NetworkEgressPolicy
from nextrace.storage.repositories import AssetRepository, EvidenceRepository, FindingRepository, JobRepository, ScopeRuleRepository

logger = logging.getLogger("nextrace.jobs.orchestrator")


class RateLimiter:
    """Token-bucket rate limiter enforcing requests-per-second constraints."""

    def __init__(self, requests_per_second: float = 2.0):
        self.rate = max(0.1, requests_per_second)
        self.tokens = self.rate
        self.last_update = time.time()
        self.lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self.lock:
                now = time.time()
                elapsed = now - self.last_update
                self.tokens = min(self.rate, self.tokens + elapsed * self.rate)
                self.last_update = now

                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
            time.sleep(0.05)


class JobOrchestrator:
    """
    Supervises job queue, concurrent execution, rate limiting, and cancellation.
    Performs target-scope preflight checks before launching adapters. This is not
    a network egress firewall for connections made internally by external tools.
    """

    def __init__(
        self,
        job_repo: JobRepository,
        scope_repo: ScopeRuleRepository,
        asset_repo: AssetRepository,
        finding_repo: Optional[FindingRepository] = None,
        evidence_repo: Optional[EvidenceRepository] = None,
        max_concurrency: int = 3,
        event_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.job_repo = job_repo
        self.scope_repo = scope_repo
        self.asset_repo = asset_repo
        self.finding_repo = finding_repo
        self.evidence_repo = evidence_repo
        if isinstance(max_concurrency, bool) or max_concurrency < 1 or max_concurrency > 32:
            raise ValueError("max_concurrency must be between 1 and 32")
        self.max_concurrency = max_concurrency
        self.event_sink = event_sink
        self.egress_policy = NetworkEgressPolicy()
        self.semaphore = threading.Semaphore(max_concurrency)
        self._cancel_tokens: Dict[str, threading.Event] = {}
        self._lock = threading.Lock()

        # Mark any active jobs from previous crashes as INTERRUPTED
        self._recover_interrupted_jobs()

    def _recover_interrupted_jobs(self) -> None:
        """Finds any running/queued jobs from previous runs and marks them as interrupted."""
        cur = self.job_repo.db.conn.cursor()
        cur.execute(
            "SELECT id FROM jobs WHERE status IN ('running', 'validating_scope');"
        )
        for row in cur.fetchall():
            jid = row[0]
            logger.warning("Recovering interrupted job %s -> marking INTERRUPTED", jid)
            self.job_repo.update_status(jid, JobStatus.INTERRUPTED, error_code="CRASH_RECOVERY")

    def _emit_event(self, job_id: str, level: str, event_type: str, message: str, details: Dict[str, Any] = None) -> None:
        ev = JobEvent(
            job_id=job_id,
            level=level,
            event_type=event_type,
            message_safe=message,
            details_redacted_json=details or {},
        )
        self.job_repo.record_event(ev)
        if self.event_sink:
            try:
                self.event_sink(ev.model_dump())
            except Exception:
                pass

    @staticmethod
    def _observation_provenance(adapter: ToolAdapter, item: Dict[str, Any]) -> tuple[str, str, Dict[str, Any]]:
        capabilities = adapter.capabilities()
        collector_name = str(capabilities.get("name") or "tool").strip()[:120] or "tool"
        is_passive = str(capabilities.get("network_activity") or "").lower().startswith("passive")
        source_type = "osint" if is_passive else "tool"
        source_name = collector_name
        provider = item.get("source")
        if is_passive and isinstance(provider, str):
            candidate = provider.strip()
            if candidate and len(candidate) <= 120 and all(char.isprintable() for char in candidate):
                source_name = candidate
        summary = dict(item)
        summary["collector_name"] = collector_name
        return source_type, source_name, summary

    def request_cancel(self, job_id: str) -> bool:
        with self._lock:
            token = self._cancel_tokens.get(job_id)
            if token:
                token.set()
                self.job_repo.update_status(job_id, JobStatus.CANCELLING)
                self._emit_event(job_id, "warning", "CANCEL_REQUESTED", "Cancellation token signaled by user")
                return True
            return False

    def run_adapter_job_sync(self, job: Job, adapter: ToolAdapter, raw_targets: List[str]) -> JobStatus:
        """Executes a bounded recon adapter after scope and egress validation.

        Discovery observations become assets. Scanner matches are deliberately stored as
        candidate findings with ``needs_review`` status; no scanner output is treated as a
        verified vulnerability without linked evidence and human review.
        """
        cancel_token = threading.Event()
        with self._lock:
            self._cancel_tokens[job.id] = cancel_token

        try:
            with self.semaphore:
                persisted = self.job_repo.get(job.id)
                if persisted is not None and persisted.status == JobStatus.CANCELLED:
                    return JobStatus.CANCELLED
                # 1. Validating Scope
                self.job_repo.update_status(job.id, JobStatus.VALIDATING_SCOPE)
                self._emit_event(job.id, "info", "SCOPE_VALIDATION", "Preflight-checking submitted targets against program scope rules...")

                rules = self.scope_repo.list_by_program(job.program_id)
                guard = ScopeGuard(rules)

                in_scope_targets = []
                for t in raw_targets:
                    dec = guard.evaluate(t)
                    if dec.is_in_scope:
                        in_scope_targets.append(t)
                    else:
                        self._emit_event(
                            job.id,
                            "warning",
                            "SCOPE_DENIAL",
                            f"Target '{t}' rejected: {dec.denial_reason}",
                        )

                if not in_scope_targets:
                    self._emit_event(job.id, "error", "JOB_FAILED", "No targets remained after scope validation")
                    self.job_repo.update_status(job.id, JobStatus.FAILED, error_code="ALL_TARGETS_OUT_OF_SCOPE")
                    return JobStatus.FAILED

                if cancel_token.is_set():
                    self.job_repo.update_status(job.id, JobStatus.CANCELLED)
                    return JobStatus.CANCELLED

                # Validate global resource limits and tool-specific options before launch.
                timeout_seconds = job.config_json.get("timeout", 300)
                if (
                    isinstance(timeout_seconds, bool)
                    or not isinstance(timeout_seconds, int)
                    or not 1 <= timeout_seconds <= 3600
                ):
                    raise ValueError("Job timeout must be an integer between 1 and 3600 seconds")
                adapter.validate_config(job.config_json)
                capabilities = adapter.capabilities()
                egress_decision = self.egress_policy.evaluate(
                    capabilities.get("network_activity")
                )
                if not egress_decision.allowed:
                    self._emit_event(
                        job.id,
                        "error",
                        "EGRESS_BLOCKED",
                        egress_decision.reason,
                        {"network_activity": capabilities.get("network_activity"),
                         "enforcement": egress_decision.enforcement},
                    )
                    self.job_repo.update_status(
                        job.id, JobStatus.FAILED, error_code="EGRESS_ENFORCEMENT_UNAVAILABLE"
                    )
                    return JobStatus.FAILED

                # 2. Running Tool
                self.job_repo.update_status(job.id, JobStatus.RUNNING)
                self._emit_event(job.id, "info", "TOOL_STARTED", f"Executing {adapter.capabilities().get('name')}...")

                argv = adapter.build_argv(in_scope_targets, job.config_json)
                allowed_addresses = self.egress_policy.allowed_addresses(in_scope_targets)
                if egress_decision.backend is not None and not allowed_addresses:
                    self._emit_event(
                        job.id,
                        "error",
                        "EGRESS_BLOCKED",
                        "No resolvable in-scope address is available for the OS egress allowlist",
                    )
                    self.job_repo.update_status(
                        job.id, JobStatus.FAILED, error_code="EGRESS_ALLOWLIST_EMPTY"
                    )
                    return JobStatus.FAILED
                code, stdout, stderr = adapter.supervisor.run_command(
                    argv,
                    timeout_seconds=timeout_seconds,
                    cancel_event=cancel_token,
                    egress_backend=egress_decision.backend,
                    allowed_addresses=allowed_addresses,
                )

                if cancel_token.is_set():
                    self._emit_event(job.id, "warning", "JOB_CANCELLED", "Tool execution aborted by user cancellation")
                    self.job_repo.update_status(job.id, JobStatus.CANCELLED)
                    return JobStatus.CANCELLED

                # 3. Parse Output & Populate Assets
                tool_evidence = None
                if self.evidence_repo is not None:
                    tool_evidence = self.evidence_repo.create_tool_output(
                        job.program_id,
                        job.id,
                        str(adapter.capabilities().get("name", "tool")),
                        stdout,
                        stderr,
                    )
                parsed = adapter.parse_output(stdout, stderr)
                discovered_count = 0
                candidate_count = 0
                scope_rejected_count = 0

                for item in parsed:
                    val = item.get("value")
                    if not val:
                        continue
                    # Re-verify discovered asset with scope guard
                    dec = guard.evaluate(val)
                    if not dec.is_in_scope:
                        scope_rejected_count += 1
                        self._emit_event(
                            job.id,
                            "warning",
                            "OUTPUT_SCOPE_DENIAL",
                            "A tool output was rejected by the scope guard and was not persisted as an asset",
                            {"canonical_host": dec.canonical_host, "denial_reason": dec.denial_reason or "out_of_scope"},
                        )
                        continue
                    asset_type_str = item.get("asset_type", "subdomain")
                    try:
                        atype = AssetType(asset_type_str)
                    except ValueError:
                        atype = AssetType.DOMAIN

                    # Preserve URL path identity for endpoint/JS assets. ScopeGuard's
                    # canonical_host is intentionally host-only; using it as the asset
                    # key would collapse every discovered route on a host into one asset.
                    canonical_asset_value = (
                        val if atype in {AssetType.URL, AssetType.ENDPOINT, AssetType.JS_FILE}
                        else dec.canonical_host if dec.canonical_host != "invalid" else val
                    )
                    asset = Asset(
                        program_id=job.program_id,
                        asset_type=atype,
                        canonical_value=canonical_asset_value,
                        display_value=val,
                        scope_status=dec.status,
                    )
                    self.asset_repo.upsert(asset)

                    source_type, source_name, observation_summary = self._observation_provenance(adapter, item)
                    obs = AssetObservation(
                        asset_id=asset.id,
                        source_type=source_type,
                        source_name=source_name,
                        job_id=job.id,
                        raw_evidence_id=tool_evidence.id if tool_evidence else None,
                        summary_json=observation_summary,
                    )
                    self.asset_repo.add_observation(obs)
                    discovered_count += 1

                    if item.get("finding_candidate") and self.finding_repo is not None:
                        try:
                            severity = Severity(str(item.get("severity", "unrated")).lower())
                        except ValueError:
                            severity = Severity.UNRATED
                        try:
                            confidence = Confidence(str(item.get("confidence", "medium")).lower())
                        except ValueError:
                            confidence = Confidence.MEDIUM
                        title = str(item.get("title") or item.get("template_id") or "Scanner match requires review")
                        existing = self.finding_repo.find_scanner_candidate(job.program_id, asset.id, title)
                        if existing is not None:
                            if tool_evidence is not None:
                                self.finding_repo.link_evidence(existing.id, tool_evidence.id)
                            continue
                        candidate = Finding(
                            program_id=job.program_id,
                            asset_id=asset.id,
                            title=title,
                            category="scanner_candidate",
                            severity=severity,
                            confidence=confidence,
                            status=FindingStatus.NEEDS_REVIEW,
                            evidence_ids=[tool_evidence.id] if tool_evidence else [],
                            impact="Automated match only; impact is not established until independently reproduced.",
                            actual_behavior="A bounded scanner reported a match; see job observation for provenance.",
                            expected_behavior="A human reviewer must reproduce the behavior and attach evidence.",
                            reproduction_steps_md="Re-run only after scope review; attach request/response evidence before verification.",
                            remediation_md="Review the selected template and validate the finding against the application owner’s expected behavior.",
                            review_reason="Created from scanner output; never auto-verified.",
                        )
                        self.finding_repo.create(candidate)
                        candidate_count += 1

                summary = {
                    "targets_checked": len(in_scope_targets),
                    "discovered_count": discovered_count,
                    "candidate_findings": candidate_count,
                    "scope_rejected_count": scope_rejected_count,
                    "exit_code": code,
                }
                status = JobStatus.COMPLETED if code == 0 else JobStatus.PARTIAL
                self.job_repo.update_status(job.id, status, summary=summary)
                self._emit_event(job.id, "info", "JOB_FINISHED", f"Finished with {discovered_count} discovered assets", summary)
                return status

        except Exception as e:
            logger.exception("Error executing job %s: %s", job.id, e)
            self._emit_event(job.id, "error", "JOB_FAILED", f"Unexpected execution error: {str(e)}")
            self.job_repo.update_status(job.id, JobStatus.FAILED, error_code=str(e))
            return JobStatus.FAILED
        finally:
            with self._lock:
                self._cancel_tokens.pop(job.id, None)
