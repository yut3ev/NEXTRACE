# Recon & Scanning Engine Audit

> Status: Phase 0 audit — repository inspection only. No live targets were contacted.

## Executive finding

NEXTRACE has useful foundations (typed adapters, a scope preflight, normalized observations, a subprocess supervisor, cancellation, output limits, and an egress-policy abstraction), but it is not yet a dependable end-to-end recon platform. The main gap is the execution contract between a user-visible workflow, job creation, adapter selection, authorization, platform enforcement, process execution, parsing, and persistence.

A tool appearing in the manifest or registry is not proof that its operation can execute. A successful fixture test is not proof of live scanner compatibility or correct findings.

## Current execution path

1. A UI/API caller creates a job and selects a tool/targets/configuration.
2. `ToolRegistry` instantiates dedicated adapters for Subfinder, dnsx, HTTPX, Katana, Nuclei, and ffuf. Other manifest entries receive `GenericCliAdapter`, which deliberately refuses execution.
3. `JobOrchestrator.run_adapter_job_sync` loads the program scope rules and evaluates each submitted target with `ScopeGuard`.
4. The adapter validates its configuration and builds an argv list (no shell string).
5. `NetworkEgressPolicy` decides whether the adapter may run. Active tools are fail-closed unless a supported OS-level egress backend is available and self-checks.
6. `ProcessSupervisor` launches the process, drains stdout/stderr concurrently, applies a timeout/output cap, supports cancellation, and sanitizes the child environment.
7. The adapter parses stdout into normalized observations.
8. Every parsed value is checked against ScopeGuard again before asset persistence. Scanner matches become `needs_review` candidate findings; they are not automatically verified.

## Confirmed blockers and risks

### P0 — LocalLab backend also did not isolate child-process networking (patched on this branch)

- The original `LocalLabEgressBackend` verified only that submitted IP addresses were loopback/private and then returned the original argv unchanged. It could not constrain redirects, secondary connections, or tool-initiated requests to those addresses.
- This branch retains its private-address validation helper but makes `verify()` fail, so the orchestrator cannot mistake target validation for process-level isolation. Active subprocess scans remain blocked until an external lab firewall/network boundary is verified.

### P0 — Windows egress backend previously reported a false-positive enforcement state (patched on this branch)

- The repository contained a `WindowsFirewallEgressBackend` whose `verify()` returned success after checking only that the process was elevated and `netsh.exe` existed. Its `wrap_argv()` returned the original child argv unchanged: it installed no firewall rule, no per-process filter, and no address allowlist.
- This meant an active job could be authorized while its child process was not actually constrained. That is a security boundary failure, not merely a missing feature.
- This branch changes the Windows backend to fail closed unconditionally until process-bound WFP/Firewall enforcement is implemented and verified. The wrapper now refuses launch, and regression tests cover both direct invocation and policy evaluation.

### P0 — Execution is not portable across Windows and Linux yet

- `docs/SECURITY_BOUNDARIES.md` explicitly states that the production egress backend is Linux-only and opt-in; Windows has no production backend and must remain fail-closed.
- Therefore, active HTTP/DNS/crawler/scanner adapters can be visible and installed but still cannot run through the orchestrator on Windows, and Linux requires external systemd provisioning.
- The December 2026 verification record reports all six tools missing in the audit environment and active execution blocked. The test suites were fixture/local tests, not live scanner trials.

### P0 — There is no end-to-end recon workflow

- The orchestrator runs one adapter job at a time. There is no verified pipeline that chains passive discovery → DNS resolution → HTTP probing → crawling/URL collection → content discovery → selected vulnerability checks.
- Discovery outputs are persisted as assets, but the inspected path does not demonstrate dependency scheduling, per-stage fan-out, deduplication across stages, or resumable pipeline state.
- A single tool's output can be stored, but this is not the same as an orchestrated attack-surface inventory.

### P1 — Adapter availability and actual support are easy to confuse

- Dedicated adapters exist for six tools, but registry entries for other tools intentionally use a discovery-only generic adapter.
- Tool status must be surfaced as separate states: installed, version-known, adapter-implemented, config-valid, egress-ready, execution-ready, and last-execution-verified.
- The existing status record must not label a tool as usable merely because its binary is on PATH.

### P1 — Findings are candidates, not verified vulnerabilities

- Nuclei output is parsed as a scanner match with medium confidence and review required.
- The orchestrator creates `NEEDS_REVIEW` findings and uses tool output as provenance/evidence. This is a good safety boundary, but a report must clearly distinguish scanner matches, analyst-validated findings, and confirmed impact.
- The current generic evidence path stores bounded process output; request/response-level reproduction evidence and per-match provenance need a richer typed representation.

### P1 — Scope checks need stronger end-to-end semantics

- The orchestrator checks submitted targets before launch and parsed values before persistence.
- These checks do not, by themselves, constrain every socket opened internally by an external binary, discovered redirect, DNS lookup, or crawler link.
- The OS egress boundary must be enforced outside the process and tested on both supported platforms. A proxy environment variable or a preflight-only check is not an equivalent control.
- Scope must be re-evaluated for every stage target and every discovered URL before it is scheduled for active interaction.

### P1 — Adapter contracts need live compatibility tests

- Existing adapter tests validate argv construction and parse fixtures. They do not prove current upstream CLI flag compatibility, cancellation under load, or correct behavior against a controlled target.
- Tool version detection should be paired with a supported-version/capability check and an actionable compatibility state.
- Parsers should retain structured raw records and normalized fields while rejecting malformed URLs/hosts and bounding per-record sizes/counts.

## Platform strategy

### Linux

- Support a hardened, documented egress backend with a self-test and explicit allowlist. Keep active execution disabled if the backend cannot prove enforcement.
- Validate on supported distributions and systemd versions. Do not silently fall back to direct networking.
- Package tool installation as an explicit operator-controlled setup step; never download or execute binaries silently.

### Windows

- Do not claim active scanning support until a Windows process/network isolation backend is implemented and integration-tested.
- Evaluate Windows Filtering Platform (WFP) or Windows Firewall policy via a dedicated, least-privilege helper/service. The enforcement must bind the child process identity to resolved in-scope addresses and fail closed if policy installation or verification fails.
- Until then, passive collection and offline imports can remain available; active adapters must report a clear platform-blocked reason.

## Target architecture (preserve existing layers)

Keep the current domain models, repositories, API contracts, ScopeGuard, and adapter interface. Add orchestration around them rather than replacing them:

- **ReconPlan**: declarative stages, input/output asset types, dependencies, limits, and required authorization mode.
- **ReconRunCoordinator**: creates/advances stages using existing job records and orchestrator execution; persists stage state using additive schema migrations.
- **StageResolver**: selects only in-scope, deduplicated observations from prior stages.
- **CapabilityGate**: checks binary, version, adapter, config, OS, egress self-test, and operator approval before enqueue.
- **EvidenceNormalizer**: typed provenance for source tool, version, timestamp, target, response metadata, and redacted evidence.
- **PlatformEgress**: separate Linux and Windows implementations behind the existing egress interface; fail closed by default.
- **Integration tests**: deterministic local lab targets and fake binaries for parser/process tests; never use public targets in CI.

## Implementation sequence

| Increment | Deliverable | Exit criteria |
|---|---|---|
| 0 | This audit and baseline map | Current claims match code; no unverified capability is presented as working |
| 1 | Execution/capability contract | Every tool has explicit support state, supported versions, platform gate, and actionable blocked reason |
| 2 | Reliable core recon chain | Passive subdomain collection → DNS → HTTP probe, deduplicated and persisted with provenance |
| 3 | Web surface discovery | Crawl, archive URL ingestion, JS/API extraction, and bounded path discovery, all stage-scope checked |
| 4 | Vulnerability assessment | Reviewed template packs and non-destructive checks; matches remain candidates until analyst validation |
| 5 | Windows egress enforcement | Real OS-level enforcement and integration tests; no proxy-only fallback |
| 6 | Cross-platform release validation | Windows + Linux install, tool setup, cancellation, persistence, and lab end-to-end tests |

## Acceptance criteria

- Existing database files open without destructive migration; all schema changes are additive and backed up.
- Existing API routes, payloads, and desktop workflows remain compatible.
- ScopeGuard remains mandatory before every active stage and after every discovery output.
- Active execution is disabled unless OS-level egress enforcement is positively verified for the current run.
- Recon results show source, timestamp, stage, confidence, and scope decision.
- Scanner matches are never silently promoted to verified findings.
- Linux and Windows CI cover pure logic, fake executables, parser fixtures, and platform-specific policy tests. Controlled lab E2E tests are separate from public CI.
- No fabricated metrics, assets, findings, or successful-scan states appear in the UI.

## Files inspected

- `engine/nextrace/adapters/base.py`
- `engine/nextrace/adapters/registry.py`
- `engine/nextrace/adapters/{subfinder,dnsx,httpx,katana,ffuf,nuclei}.py`
- `engine/nextrace/jobs/orchestrator.py`
- `engine/nextrace/jobs/process_supervisor.py`
- `engine/nextrace/security/egress.py` (contract referenced by orchestrator and security boundary documentation)
- `engine/tests/test_adapters.py`
- `docs/SECURITY_BOUNDARIES.md`
- `docs/TEST_RESULTS.md`
- `config/tool-manifest.yaml` (referenced by registry and tests)

## Incremental implementation update — analyst verification workflow

The current branch adds a human review gate on top of the existing candidate-finding pipeline:

- `engine/nextrace/analysis/finding_review.py` centralizes analyst decisions and redacts review text before persistence.
- A finding can only become `verified` when it has at least one linked evidence item that belongs to the same program and remains readable from the evidence store.
- Verification also requires explicit actual behavior, expected behavior, and reproducible steps. Scanner output or a severity label alone is insufficient.
- `false_positive`, `accepted_risk`, `needs_review`, and `reopened` decisions require a non-empty analyst reason.
- `FindingRepository.update_review` persists the status and structured review details atomically.
- The existing `findings.update_status` IPC command is retained and extended with optional `actual_behavior`, `expected_behavior`, `reproduction_steps_md`, `remediation_md`, and `actor` fields. Its response shape remains the existing Finding model.
- When configured, the audit repository records the analyst status transition.

This is a workflow guardrail, not a claim that a vulnerability was independently proven by automation. The analyst remains responsible for reviewing the evidence and deciding whether the reproduction is safe and valid.