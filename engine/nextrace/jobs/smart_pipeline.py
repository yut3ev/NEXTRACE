"""Smart Multi-Stage Assessment Pipeline Orchestrator.

Chains authorized, scope-enforced security assessment stages:
  1. Target Intake & Scope Lock (ScopeGuard)
  2. Deep Passive Discovery (OSINT providers + Subfinder if installed)
  3. Approval-Gated Active Probing (dnsx -> httpx -> katana; fail-closed unless approved & egress-verified)
  4. Context-Aware Analysis (High-value endpoint classification, CVE/KEV correlation, TestPlanner matrix)
  5. Deterministic Prioritization & Surface Correlation
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Sequence

from nextrace.adapters.registry import ToolRegistry
from nextrace.analysis.cve_matcher import match_local_cves
from nextrace.analysis.surface_graph import build_attack_surface_graph
from nextrace.domain.enums import AssetType, JobStatus, JobType, ScopeStatus
from nextrace.domain.models import Asset, Job, JobEvent, Program
from nextrace.jobs.orchestrator import JobOrchestrator
from nextrace.osint.providers import OSINTAggregator
from nextrace.planning.test_planner import TestPlanner, planned_test_to_dict
from nextrace.scope.guard import ScopeGuard
from nextrace.security.egress import NetworkEgressPolicy
from nextrace.security.redaction import RedactionEngine
from nextrace.security.secrets import SecretStore
from nextrace.storage.repositories import (
    AssetRepository,
    EvidenceRepository,
    FindingRepository,
    JobRepository,
    ScopeRuleRepository,
)

_HIGH_VALUE_RULES: tuple[tuple[str, int, str, re.Pattern[str]], ...] = (
    ("bola_idor_candidate", 35, "Test object-level authorization (BOLA/IDOR) in Auth Replay Lab", re.compile(r"(?:/\{[^}]+\}|/\d+(?:/|$)|(?:user|account|order|invoice|org|tenant)[_-]?id)", re.I)),
    ("admin_privileged_surface", 30, "Verify role-based access control (BFLA / OWASP WSTG-ATHZ-02)", re.compile(r"/(?:admin|internal|manage|console|staff|superuser|debug|actuator)", re.I)),
    ("auth_session_surface", 25, "Review authentication, token handling & session flags (WSTG-ATHN / SESS)", re.compile(r"/(?:auth|login|signin|oauth|token|sso|reset|password|session)", re.I)),
    ("graphql_api_surface", 25, "Inspect GraphQL authorization, batching & introspection boundaries", re.compile(r"(?:graphql|\bgql\b)", re.I)),
    ("file_export_surface", 20, "Check path traversal, SSRF & export authorization controls", re.compile(r"/(?:upload|download|export|import|file|proxy|webhook|fetch)", re.I)),
)


def score_and_prioritize_program(
    program: Program,
    assets: Sequence[Asset],
    findings: Sequence[Any],
    evidence_items: Sequence[Any],
) -> Dict[str, Any]:
    """Computes deterministic, evidence-backed risk & priority rankings from stored records."""
    in_scope_assets = [a for a in assets if a.scope_status == ScopeStatus.IN_SCOPE]
    cve_report = match_local_cves(assets=assets)
    plan_items = [planned_test_to_dict(item) for item in TestPlanner().plan(in_scope_assets)[:25]]
    graph = build_attack_surface_graph(program, list(assets), list(findings), list(evidence_items))

    finding_counts_by_asset: Dict[str, int] = {}
    for f in findings:
        if getattr(f, "asset_id", None):
            finding_counts_by_asset[f.asset_id] = finding_counts_by_asset.get(f.asset_id, 0) + 1

    prioritized_targets: List[Dict[str, Any]] = []
    for asset in in_scope_assets:
        score = int(asset.importance) * 5
        reasons: List[str] = []
        recommended_actions: List[str] = []

        for tag, pts, action, pattern in _HIGH_VALUE_RULES:
            if pattern.search(asset.canonical_value) or pattern.search(asset.display_value):
                score += pts
                reasons.append(tag.replace("_", " "))
                if action not in recommended_actions:
                    recommended_actions.append(action)

        linked_f = finding_counts_by_asset.get(asset.id, 0)
        if linked_f:
            score += min(30, linked_f * 15)
            reasons.append(f"{linked_f} linked finding(s)")

        if asset.asset_type == AssetType.TECHNOLOGY:
            score += 10
            reasons.append("fingerprinted stack")
            recommended_actions.append("Correlate with local CVE / KEV catalog")

        if reasons:
            prioritized_targets.append({
                "asset_id": asset.id,
                "asset_type": asset.asset_type.value,
                "value": asset.display_value,
                "priority_score": min(100, score),
                "reasons": reasons,
                "recommended_actions": recommended_actions[:3],
            })

    prioritized_targets.sort(key=lambda item: (-item["priority_score"], item["value"]))

    return {
        "program_id": program.id,
        "program_name": program.name,
        "counts": {
            "total_assets": len(assets),
            "in_scope_assets": len(in_scope_assets),
            "technologies": sum(1 for a in assets if a.asset_type == AssetType.TECHNOLOGY),
            "findings": len(findings),
            "verified_findings": sum(1 for f in findings if getattr(f.status, "value", str(f.status)) == "verified"),
            "cve_hypotheses": cve_report["match_count"],
            "cisa_kev_alerts": cve_report["kev_count"],
            "planned_tests": len(plan_items),
        },
        "prioritized_targets": prioritized_targets[:15],
        "cve_hypotheses": cve_report["hypotheses"][:15],
        "smart_test_matrix": plan_items[:15],
        "graph_summary": graph["summary"],
    }


class SmartAssessmentPipeline:
    """Runs a coordinated 5-stage scope-enforced assessment campaign."""

    def __init__(
        self,
        scope_repo: ScopeRuleRepository,
        asset_repo: AssetRepository,
        job_repo: JobRepository,
        finding_repo: FindingRepository,
        evidence_repo: Optional[EvidenceRepository] = None,
        secret_store: Optional[SecretStore] = None,
        event_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
        osint_http_get: Optional[Callable[[str, Dict[str, str], float], tuple[int, str]]] = None,
    ) -> None:
        self.scope_repo = scope_repo
        self.asset_repo = asset_repo
        self.job_repo = job_repo
        self.finding_repo = finding_repo
        self.evidence_repo = evidence_repo
        self.secret_store = secret_store
        self.event_sink = event_sink
        self.osint_http_get = osint_http_get
        self.redactor = RedactionEngine()

    def _emit(self, job_id: str, level: str, event_type: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        ev = JobEvent(
            job_id=job_id,
            level=level,
            event_type=event_type,
            message_safe=self.redactor.redact_text(message)[:400],
            details_redacted_json=details or {},
        )
        self.job_repo.record_event(ev)
        if self.event_sink:
            try:
                self.event_sink(ev.model_dump())
            except Exception:
                pass

    def _load_registry(self) -> ToolRegistry:
        manifest = Path(__file__).resolve().parents[3] / "config" / "tool-manifest.yaml"
        if not manifest.exists():
            manifest = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.yaml"
        return ToolRegistry(manifest)

    def run(
        self,
        program: Program,
        target: str,
        *,
        osint_providers: Optional[Sequence[str]] = None,
        include_active: bool = False,
        active_approved: bool = False,
        run_subfinder: bool = True,
    ) -> Dict[str, Any]:
        clean_target = target.strip().lower()
        rules = self.scope_repo.list_by_program(program.id)
        guard = ScopeGuard(rules)
        decision = guard.evaluate(clean_target)
        if not decision.is_in_scope:
            raise PermissionError(f"Target '{clean_target}' is outside program scope: {decision.denial_reason or 'No matching include rule'}")

        canonical_host = decision.canonical_host
        job = Job(
            program_id=program.id,
            job_type=JobType.VERIFICATION,
            status=JobStatus.VALIDATING_SCOPE,
            config_json={
                "pipeline": "smart_assessment",
                "target": canonical_host,
                "include_active": include_active,
                "active_approved": active_approved,
            },
            scope_snapshot_json={"rules": [r.model_dump() for r in rules]},
        )
        self.job_repo.create(job)
        stages: List[Dict[str, Any]] = []

        # Stage 1: Target Intake & Scope Lock
        self._emit(job.id, "info", "STAGE_1_SCOPE_LOCK", f"Target '{canonical_host}' verified in-scope ({len(rules)} rules loaded).")
        stages.append({
            "stage": 1,
            "name": "Target Intake & Scope Lock",
            "status": "completed",
            "detail": f"Canonical target '{canonical_host}' authorized under {len(rules)} scope rule(s).",
        })

        self.job_repo.update_status(job.id, JobStatus.RUNNING)

        # Stage 2: Deep Passive Discovery (OSINT + Subfinder)
        agg = OSINTAggregator(self.asset_repo, secret_store=self.secret_store, http_get=self.osint_http_get)
        ready_providers = [p["id"] for p in agg.list_providers() if p["ready"]]
        chosen_providers = [p for p in (osint_providers or ready_providers) if p in ready_providers]
        osint_persisted = 0
        osint_rejected = 0
        osint_errors = 0

        if chosen_providers:
            try:
                osint_res = agg.query(program.id, canonical_host, guard, chosen_providers, persist=True)
                osint_persisted = osint_res["persisted_count"]
                osint_rejected = osint_res["rejected_out_of_scope"]
                osint_errors = sum(1 for pr in osint_res["providers"] if pr["status"] != "ok")
                self._emit(
                    job.id,
                    "info",
                    "STAGE_2_PASSIVE_OSINT",
                    f"Queried {len(chosen_providers)} passive OSINT provider(s): {osint_persisted} in-scope persisted, {osint_rejected} out-of-scope rejected.",
                    {"providers": chosen_providers, "errors": osint_errors},
                )
            except Exception as exc:
                osint_errors += 1
                self._emit(job.id, "warning", "STAGE_2_PASSIVE_OSINT_WARNING", f"Passive OSINT step skipped/errored: {exc}")

        subfinder_ran = False
        registry = self._load_registry()
        if run_subfinder:
            sub_adapter = registry.adapters.get("subfinder")
            if sub_adapter is not None and sub_adapter.detect():
                sub_job = Job(program_id=program.id, job_type=JobType.SUBDOMAIN_DISCOVERY, config_json={"timeout": 120})
                self.job_repo.create(sub_job)
                orch = JobOrchestrator(
                    self.job_repo, self.scope_repo, self.asset_repo,
                    finding_repo=self.finding_repo, evidence_repo=self.evidence_repo, event_sink=self.event_sink,
                )
                orch.run_adapter_job_sync(sub_job, sub_adapter, [canonical_host])
                subfinder_ran = True

        stages.append({
            "stage": 2,
            "name": "Deep Passive Discovery",
            "status": "completed",
            "detail": f"OSINT providers: {len(chosen_providers)} ({osint_persisted} persisted, {osint_rejected} out-of-scope rejected, {osint_errors} provider errors); Subfinder: {'ran' if subfinder_ran else 'not installed'}.",
        })

        # Stage 3: Approval-Gated Active Probing
        egress_decision = NetworkEgressPolicy().evaluate("active_http")
        active_tools_ran: List[str] = []
        if not include_active:
            stages.append({
                "stage": 3,
                "name": "Approval-Gated Active Probing",
                "status": "skipped",
                "detail": "Passive Deep mode selected; active network probing was not requested.",
            })
            self._emit(job.id, "info", "STAGE_3_SKIPPED", "Active probing skipped (Passive Deep mode).")
        elif not active_approved:
            stages.append({
                "stage": 3,
                "name": "Approval-Gated Active Probing",
                "status": "blocked",
                "detail": "Explicit human approval (active_approved=true) is required before active probing.",
            })
            self._emit(job.id, "warning", "STAGE_3_APPROVAL_REQUIRED", "Active probing blocked: explicit user approval not granted.")
        elif not egress_decision.allowed:
            stages.append({
                "stage": 3,
                "name": "Approval-Gated Active Probing",
                "status": "blocked",
                "detail": f"Fail-closed: {egress_decision.reason}",
            })
            self._emit(job.id, "warning", "STAGE_3_EGRESS_BLOCKED", egress_decision.reason)
        else:
            orch = JobOrchestrator(
                self.job_repo, self.scope_repo, self.asset_repo,
                finding_repo=self.finding_repo, evidence_repo=self.evidence_repo, event_sink=self.event_sink,
            )
            discovered_hosts = sorted({
                a.canonical_value for a in self.asset_repo.list_by_program(program.id, ScopeStatus.IN_SCOPE)
                if a.asset_type in {AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP}
            }) or [canonical_host]
            for tool_id, jtype in (("dnsx", JobType.DNS_RESOLUTION), ("httpx", JobType.WEB_PROBING), ("katana", JobType.CRAWL)):
                adapter = registry.adapters.get(tool_id)
                if adapter is not None and adapter.detect():
                    child_job = Job(program_id=program.id, job_type=jtype, config_json={"timeout": 180, "rate_limit": 2})
                    self.job_repo.create(child_job)
                    orch.run_adapter_job_sync(child_job, adapter, discovered_hosts[:25])
                    active_tools_ran.append(tool_id)
            stages.append({
                "stage": 3,
                "name": "Approval-Gated Active Probing",
                "status": "completed" if active_tools_ran else "skipped",
                "detail": f"Executed active adapters: {', '.join(active_tools_ran)}" if active_tools_ran else "Egress verified, but no active adapters (dnsx/httpx/katana) are installed on PATH.",
            })
            self._emit(job.id, "info", "STAGE_3_ACTIVE_DONE", stages[-1]["detail"])

        # Stage 4 & 5: Context-Aware Deep Analysis, Test Matrix & Risk Prioritization
        assets = self.asset_repo.list_by_program(program.id)
        findings = self.finding_repo.list_by_program(program.id)
        evidence_items = self.evidence_repo.list_by_program(program.id) if self.evidence_repo is not None else []
        intelligence = score_and_prioritize_program(program, assets, findings, evidence_items)

        stages.append({
            "stage": 4,
            "name": "Context-Aware Analysis & Test Matrix",
            "status": "completed",
            "detail": (
                f"Identified {len(intelligence['prioritized_targets'])} high-value target(s), "
                f"{intelligence['counts']['cve_hypotheses']} CVE hypotheses ({intelligence['counts']['cisa_kev_alerts']} KEV), "
                f"and {intelligence['counts']['planned_tests']} prioritized test recommendations."
            ),
        })
        self._emit(job.id, "info", "STAGE_4_ANALYSIS", stages[-1]["detail"])

        stages.append({
            "stage": 5,
            "name": "Surface Correlation & Prioritization",
            "status": "completed",
            "detail": (
                f"Surface graph mapped {intelligence['graph_summary']['total_nodes']} nodes and "
                f"{intelligence['graph_summary']['total_edges']} relationships."
            ),
        })
        self._emit(job.id, "info", "STAGE_5_COMPLETE", stages[-1]["detail"])

        summary = {
            "pipeline": "smart_assessment",
            "target": canonical_host,
            "discovered_count": intelligence["counts"]["total_assets"],
            "in_scope_assets": intelligence["counts"]["in_scope_assets"],
            "high_value_targets": len(intelligence["prioritized_targets"]),
            "cve_hypotheses": intelligence["counts"]["cve_hypotheses"],
            "active_tools_ran": active_tools_ran,
        }
        self.job_repo.update_status(job.id, JobStatus.COMPLETED, summary=summary)

        return {
            "job_id": job.id,
            "status": JobStatus.COMPLETED.value,
            "target": canonical_host,
            "stages": stages,
            "intelligence": intelligence,
        }
