"""Smart Multi-Stage Assessment Pipeline Orchestrator.

Chains authorized, scope-enforced security assessment stages:
  1. Target Intake & Scope Lock (ScopeGuard)
  2. Deep Passive Discovery (OSINT providers + Subfinder if installed)
  3. Approval-Gated Active Probing (dnsx -> httpx -> katana; fail-closed unless approved & egress-verified)
  4. Context-Aware Analysis (High-value endpoint classification, CVE/KEV correlation, TestPlanner matrix)
  5. Deterministic Prioritization & Surface Correlation
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from nextrace.adapters.registry import ToolRegistry
from nextrace.analysis.correlation_engine import synthesize_attack_chains
from nextrace.analysis.cve_matcher import match_local_cves, query_live_osv_and_kev
from nextrace.analysis.surface_graph import build_attack_surface_graph
from nextrace.domain.enums import AssetType, JobStatus, JobType, ScopeStatus
from nextrace.domain.models import Asset, Job, JobEvent, Program
from nextrace.http.live_auditor import LiveSecurityAuditor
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


def _is_private_or_local_host(host: str) -> bool:
    """Returns True for localhost, .local/.internal names, or loopback/RFC1918/link-local IPs."""
    clean = host.strip().lower().rstrip(".")
    if clean in {"localhost"} or clean.endswith((".local", ".internal", ".localhost", ".lan")):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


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
    chains_report = synthesize_attack_chains(assets, findings, cve_report["hypotheses"])

    return {
        "program_id": program.id,
        "program_name": program.name,
        "posture_score": chains_report["posture_score"],
        "counts": {
            "total_assets": len(assets),
            "in_scope_assets": len(in_scope_assets),
            "technologies": sum(1 for a in assets if a.asset_type == AssetType.TECHNOLOGY),
            "findings": len(findings),
            "verified_findings": sum(1 for f in findings if getattr(f.status, "value", str(f.status)) == "verified"),
            "cve_hypotheses": cve_report["match_count"],
            "cisa_kev_alerts": cve_report["kev_count"],
            "planned_tests": len(plan_items),
            "attack_chains": chains_report["chain_count"],
        },
        "prioritized_targets": prioritized_targets[:15],
        "cve_hypotheses": cve_report["hypotheses"][:15],
        "attack_chains": chains_report["chains"],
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
        live_client_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.scope_repo = scope_repo
        self.asset_repo = asset_repo
        self.job_repo = job_repo
        self.finding_repo = finding_repo
        self.evidence_repo = evidence_repo
        self.secret_store = secret_store
        self.event_sink = event_sink
        self.osint_http_get = osint_http_get
        self.live_client_factory = live_client_factory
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
        allow_private_networks: bool = False,
        use_live_osv: bool = False,
        path_discovery_config: Optional[Dict[str, Any]] = None,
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
        is_local_target = _is_private_or_local_host(canonical_host)
        if osint_providers is not None:
            chosen_providers = [p for p in osint_providers if p in ready_providers]
        else:
            chosen_providers = [] if is_local_target else ready_providers
        osint_persisted = 0
        osint_rejected = 0
        osint_errors = 0

        if is_local_target and not chosen_providers:
            self._emit(
                job.id,
                "info",
                "STAGE_2_OSINT_SKIPPED_LOCAL",
                f"Skipped public OSINT queries for private/local target '{canonical_host}' to avoid noisy external archive pollution.",
            )
        elif chosen_providers:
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
        if run_subfinder and not is_local_target:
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

        # Stage 3: Approval-Gated Active Probing (Built-in Python Auditor + External Adapters)
        egress_decision = NetworkEgressPolicy().evaluate("active_http")
        active_tools_ran: List[str] = []
        live_audit_findings = 0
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
        else:
            # 3A: Built-in cross-platform Scoped Security Auditor via HardenedHttpClient
            live_audit_error: Optional[str] = None
            if self.evidence_repo is not None:
                try:
                    auditor = LiveSecurityAuditor(
                        scope_guard=guard,
                        asset_repo=self.asset_repo,
                        finding_repo=self.finding_repo,
                        evidence_repo=self.evidence_repo,
                        allow_private_networks=allow_private_networks,
                        client_factory=self.live_client_factory,
                    )
                    target_probe_url = clean_target if "://" in clean_target else f"https://{canonical_host}"
                    live_res = auditor.audit_url(program.id, target_probe_url)
                    active_tools_ran.append("built_in_live_auditor")
                    live_audit_findings = int(live_res.get("finding_count", 0))
                    self._emit(
                        job.id,
                        "info",
                        "STAGE_3_BUILT_IN_AUDIT",
                        f"Built-in Scoped Auditor inspected {live_res['target_url']} (HTTP {live_res['status_code']}): "
                        f"{live_audit_findings} candidate findings, {len(live_res['technologies'])} tech detected.",
                    )
                except Exception as exc:
                    live_audit_error = self.redactor.redact_text(str(exc))
                    self._emit(job.id, "warning", "STAGE_3_BUILT_IN_AUDIT_WARNING", f"Built-in live auditor error: {live_audit_error}")

            # 3B: External adapters run as a real dependency chain. Each stage
            # consumes only the typed outputs of the previous stage; in particular,
            # dnsx must never receive IP literals and Katana must receive HTTP(S) URLs.
            active_tools_failed: List[str] = []
            if egress_decision.allowed:
                orch = JobOrchestrator(
                    self.job_repo, self.scope_repo, self.asset_repo,
                    finding_repo=self.finding_repo, evidence_repo=self.evidence_repo, event_sink=self.event_sink,
                )

                def scoped_values(asset_types: set[AssetType]) -> List[str]:
                    values: set[str] = set()
                    for asset in self.asset_repo.list_by_program(program.id, ScopeStatus.IN_SCOPE):
                        if asset.asset_type not in asset_types:
                            continue
                        value = asset.canonical_value
                        if value and guard.evaluate(value).is_in_scope:
                            values.add(value)
                    return sorted(values)

                stage_specs = (
                    ("dnsx", JobType.DNS_RESOLUTION, {AssetType.DOMAIN, AssetType.SUBDOMAIN}, [canonical_host]),
                    ("httpx", JobType.WEB_PROBING, {AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP}, [canonical_host]),
                    ("katana", JobType.CRAWL, {AssetType.URL}, []),
                )
                for tool_id, jtype, accepted_types, fallback_targets in stage_specs:
                    adapter = registry.adapters.get(tool_id)
                    if adapter is None or not adapter.detect():
                        continue
                    stage_targets = scoped_values(accepted_types) or fallback_targets
                    if not stage_targets:
                        # No HTTP URL was produced by httpx, so crawling has no valid input.
                        continue
                    child_job = Job(
                        program_id=program.id,
                        job_type=jtype,
                        config_json={"timeout": 180, "rate_limit": 2, "depth": 2},
                        scope_snapshot_json={"rules": [r.model_dump() for r in rules]},
                    )
                    self.job_repo.create(child_job)
                    child_status = orch.run_adapter_job_sync(child_job, adapter, stage_targets[:25])
                    if child_status in {JobStatus.COMPLETED, JobStatus.PARTIAL}:
                        active_tools_ran.append(tool_id)
                    else:
                        active_tools_failed.append(f"{tool_id}:{child_status.value}")

                # Optional content discovery is deliberately opt-in and runs one
                # prevalidated base URL per ffuf job (the adapter rejects batches).
                if path_discovery_config is not None:
                    ffuf_adapter = registry.adapters.get("ffuf")
                    if ffuf_adapter is None or not ffuf_adapter.detect():
                        active_tools_failed.append("ffuf:adapter_unavailable")
                    elif not isinstance(path_discovery_config, dict):
                        active_tools_failed.append("ffuf:invalid_config_type")
                    elif set(path_discovery_config) - {"wordlist_path", "rate_limit", "timeout"}:
                        active_tools_failed.append("ffuf:unsupported_config_keys")
                    else:
                        ffuf_targets = []
                        for value in scoped_values({AssetType.URL}):
                            if len(ffuf_targets) >= 10:
                                break
                            try:
                                parsed_target = urlsplit(value)
                                if (parsed_target.scheme not in ("http", "https")
                                        or not parsed_target.hostname
                                        or parsed_target.username or parsed_target.password):
                                    continue
                            except ValueError:
                                continue
                            if guard.evaluate(value).is_in_scope and value not in ffuf_targets:
                                ffuf_targets.append(value)
                        if not ffuf_targets:
                            active_tools_failed.append("ffuf:no_scoped_url_targets")
                        else:
                            ffuf_config = {
                                "timeout": path_discovery_config.get("timeout", 300),
                                "rate_limit": path_discovery_config.get("rate_limit", 1),
                                "wordlist_path": path_discovery_config.get("wordlist_path"),
                            }
                            for ffuf_target in ffuf_targets:
                                child_job = Job(
                                    program_id=program.id,
                                    job_type=JobType.FUZZING,
                                    config_json=ffuf_config,
                                    scope_snapshot_json={"rules": [r.model_dump() for r in rules]},
                                )
                                self.job_repo.create(child_job)
                                child_status = orch.run_adapter_job_sync(
                                    child_job, ffuf_adapter, [ffuf_target]
                                )
                                if child_status in {JobStatus.COMPLETED, JobStatus.PARTIAL}:
                                    if "ffuf" not in active_tools_ran:
                                        active_tools_ran.append("ffuf")
                                else:
                                    active_tools_failed.append(f"ffuf:{child_status.value}")


            stages.append({
                "stage": 3,
                "name": "Approval-Gated Active Probing",
                "status": "completed" if active_tools_ran else "blocked",
                "detail": (
                    f"Executed: {', '.join(active_tools_ran)} ({live_audit_findings} live candidate findings)."
                    if active_tools_ran
                    else (
                        f"External stage failures: {', '.join(active_tools_failed)}"
                        if active_tools_failed
                        else (
                            f"Built-in live auditor failed: {live_audit_error}"
                            if live_audit_error
                            else f"Fail-closed: {egress_decision.reason}"
                        )
                    )
                ),
            })
            self._emit(job.id, "info", "STAGE_3_ACTIVE_DONE", stages[-1]["detail"])

        # Stage 4 & 5: Context-Aware Deep Analysis, Test Matrix & Risk Prioritization
        assets = self.asset_repo.list_by_program(program.id)
        findings = self.finding_repo.list_by_program(program.id)
        evidence_items = self.evidence_repo.list_by_program(program.id) if self.evidence_repo is not None else []
        intelligence = score_and_prioritize_program(program, assets, findings, evidence_items)
        if use_live_osv:
            live_cves = query_live_osv_and_kev(assets=assets)
            intelligence["cve_hypotheses"] = live_cves["hypotheses"][:15]
            intelligence["counts"]["cve_hypotheses"] = live_cves["match_count"]
            intelligence["counts"]["cisa_kev_alerts"] = live_cves["kev_count"]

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
