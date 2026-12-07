# NEXTRACE Implementation Tracker

> The coding agent must update this file based on actual repository state and test outcomes. Do not mark tasks DONE without evidence.

## Stage 14 — Multi-Language SAST, Container/K8s IaC, OAuth/Business-Logic & Deep CSP Auditors (2026-12-07)
- [x] Offline Multi-Language SAST Sink Scanner (`engine/nextrace/analysis/sast_analyzer.py` + `analysis.sast_offline`): detects CWE-89 SQLi, CWE-78 Command Injection, CWE-502 Deserialization, CWE-1336 SSTI, CWE-79 DOM XSS, CWE-22 Path Traversal, CWE-295 TLS bypass, and CWE-327 weak crypto sinks across `.py/.js/.ts/.tsx/.php/.java/.go/.rb`.
- [x] Container, Dockerfile & Kubernetes IaC Auditor (`engine/nextrace/analysis/iac_auditor.py` + `analysis.iac_audit`): detects `docker.sock` mounts, `privileged: true`, `hostNetwork`/`hostPID`, `allowPrivilegeEscalation`, dangerous Linux capabilities, `curl|bash`, baked ENV/ARG secrets, `:latest` images, and missing non-root `USER`.
- [x] OAuth 2.0 / OIDC & Business-Logic Flow Auditor (`engine/nextrace/analysis/oauth_logic_auditor.py` + `analysis.oauth_logic_audit`): detects implicit flow, missing `state`/PKCE, HTTP `redirect_uri`, tokens leaked in `Referer`, and high-value financial/redemption endpoints missing `Idempotency-Key` or CSRF headers.
- [x] Deep CSP Weakness & Bypass Surface Auditor (`engine/nextrace/analysis/csp_dom_auditor.py` + `analysis.csp_audit` + auto-integrated into `LiveSecurityAuditor`): detects `unsafe-inline`, `unsafe-eval`, wildcard/scheme script-src, JSONP/CDN bypass hosts, missing `object-src 'none'`, `base-uri`, and `frame-ancestors`.
- [x] Surface SAST, IaC/Container, and OAuth/Business-Logic auditors directly in `TrafficPage.tsx`, add `engine/tests/test_stage14_sast_iac_oauth_csp.py`, and verify: Engine Ruff passed; Engine Pytest `168 passed, 2 skipped`; Desktop `npx tsc --noEmit` & `npm run build` passed.

## Stage 13 — Deep Security Analyzers: JWT, OWASP API/GraphQL, TLS/Takeover & Attack Chain Correlation (2026-12-07)
- [x] Deep JWT & Session Token Auditor (`engine/nextrace/analysis/jwt_analyzer.py` + `analysis.jwt_audit`): detects `alg:none`/unsigned tokens, `jku`/`x5u`/`jwk`/suspicious `kid`, missing/long `exp`, missing `iss`/`aud`, and sensitive payload leaks offline without storing raw signatures.
- [x] Deep OpenAPI & GraphQL Auditor (`engine/nextrace/analysis/api_deep_auditor.py` + `analysis.api_deep_audit`): flags OWASP API Top 10 patterns including Mass Assignment (`API3`), Excessive Data Exposure (`API3`), Unprotected/Admin operations (`API5`), SSRF/Redirect parameter sinks (`API7`), and GraphQL privileged mutations/introspection.
- [x] TLS & Subdomain Takeover Auditor (`engine/nextrace/analysis/tls_dns_auditor.py` + `audit.tls_posture` / `analysis.cname_takeover`): inspects deprecated TLS versions, weak ciphers, expired/expiring certs, and 16 cloud/SaaS dangling CNAME takeover fingerprints.
- [x] Cross-Source Attack Chain & Posture Score Engine (`engine/nextrace/analysis/correlation_engine.py` + `analysis.attack_chains`): correlates CORS+Session/JWT, API/BOLA+Mass Assignment, CISA KEV+Reachable Assets, and Secrets+Internal Surface into prioritized P0/P1 chains surfaced directly on the Command Center Dashboard (`OverviewPage.tsx`).
- [x] Add `engine/tests/test_stage13_deep_patterns.py` and verify: Engine Ruff passed; Engine Pytest `165 passed, 2 skipped`; Desktop `npx tsc --noEmit` & `npm run build` passed.

## Stage 12 — Built-in Live Scoped Security Auditor, Batch BOLA Matrix & Live OSV/CISA KEV Sync (2026-12-07)
- [x] Implement cross-platform Built-in Scoped Security Auditor (`engine/nextrace/http/live_auditor.py`) using DNS-pinned `HardenedHttpClient`: live CORS reflection check, missing security headers, insecure `Set-Cookie` flags, `OPTIONS` TRACE/TRACK check, live technology fingerprinting, safe metadata/OpenAPI discovery (`/robots.txt`, `/openapi.json`, `/swagger.json`, `/v3/api-docs`), and same-origin JS bundle extraction & secret/route analysis — persisting SHA-256 redacted Evidence + Candidate Findings.
- [x] Add Batch Auth-Matrix / BOLA Runner (`ScopedReplayLab.compare_batch` + `lab.auth_matrix_batch`) testing up to 25 in-scope endpoints across multiple identities and auto-creating evidence-backed BOLA candidate findings.
- [x] Add Live OSV.dev & CISA KEV vulnerability feed correlation (`query_live_osv_and_kev` + `intel.sync_osv_kev`).
- [x] Integrate Built-in Live Auditor & optional Live OSV/KEV directly into `SmartAssessmentPipeline` Stage 3/4, Dashboard (`OverviewPage.tsx`), Replay Lab (`TestPlannerPage.tsx`), and CVE Matcher (`CoverageReconPage.tsx`).
- [x] Add `engine/tests/test_stage12_deep_assessment.py` and verify: Engine Ruff passed; Engine Pytest `162 passed, 2 skipped`; Desktop `npx tsc --noEmit` & `npm run build` passed.

## Stage 11 — Smart 5-Stage Assessment Pipeline & Command Center Dashboard Integration (2026-12-07)
- [x] Implement `SmartAssessmentPipeline` (`engine/nextrace/jobs/smart_pipeline.py`) orchestrating Scope Lock → Passive OSINT & Subfinder → Approval-Gated Active Probing (`dnsx`/`httpx`/`katana`) → Context-Aware High-Value Endpoint & CVE/KEV Analysis → Deterministic Priority Scoring & Surface Graph Correlation.
- [x] Wire `pipeline.run` and `pipeline.summary` into `CommandDispatcher` (`engine/nextrace/ipc/dispatcher.py`) with strict `ScopeGuard`, explicit `active_approved` gate, and `JobEvent` timeline persistence.
- [x] Integrate the Smart Assessment Pipeline launcher, live 5-stage progress cards, CVE/KEV metric card, and High-Value Prioritized Targets feed directly into the Command Center Dashboard (`apps/desktop/src/pages/OverviewPage.tsx`).
- [x] Add `engine/tests/test_smart_pipeline.py` and verify: Engine Ruff passed; Engine Pytest `158 passed, 2 skipped`; Desktop `npx tsc --noEmit` & `npm run build` passed.

## Stage 10 — Multi-Source OSINT, Offline Analyzers, Replay Lab, Surface Graph, Importers, CVE/KEV & Egress (2026-12-07)
- [x] #1 Passive OSINT Aggregator (`engine/nextrace/osint/providers.py`): 9 passive providers (free: `crtsh`, `wayback`, `otx`, `hackertarget`; BYOK via `SecretStore`: `shodan`, `censys`, `securitytrails`, search-only `urlscan`, `virustotal`), all behind `ScopeGuard` with `AssetObservation(source_type="osint")`.
- [x] #2 Offline JS & Source-Map Analyzer (`engine/nextrace/analysis/js_analyzer.py`): extracts hidden API routes, GraphQL ops, WebSocket URLs, `.map` references, internal hosts, and redacted secret candidates offline.
- [x] #3 Passive HAR Security Auditor (`engine/nextrace/analysis/har_auditor.py`): checks HSTS/CSP/XCTO, permissive CORS, insecure `Set-Cookie` flags, version disclosure, and stack-trace/SQL error leakage without replaying requests.
- [x] #4 Offline Technology Fingerprinter (`engine/nextrace/analysis/tech_fingerprint.py`) + `TestPlanner` integration for `AssetType.TECHNOLOGY`.
- [x] #5 Scoped Request Replay & Auth Matrix Lab (`engine/nextrace/http/replay_lab.py`): DNS-pinned, redirect-validated `HardenedHttpClient` multi-identity comparison with status/length/JSON diff and redacted Evidence saving.
- [x] #6 Interactive Attack Surface Graph (`engine/nextrace/analysis/surface_graph.py` + SVG Graph toggle in `AssetsPage.tsx`).
- [x] #7 Multi-Format Importers (`engine/nextrace/http/multi_importer.py`): XXE-safe Burp XML, OWASP ZAP JSON, Postman v2.1, GraphQL Introspection, Nmap XML, CSV, and JSONL behind `ScopeGuard`.
- [x] #8 Local CVE / SBOM / CISA KEV Matcher (`engine/nextrace/analysis/cve_matcher.py`): correlates fingerprinted tech and `package.json` / `requirements.txt` / CycloneDX `SBOM.json` against curated local advisories & KEV.
- [x] #9 Opt-in `LocalLabEgressBackend` (loopback/RFC1918 only; refuses public IPs) & `WindowsFirewallEgressBackend` in `engine/nextrace/security/egress.py` plus `egress.status` IPC/UI visibility.
- [x] Wire all 11 new IPC commands into `dispatcher.py` and surface them across `CoverageReconPage`, `TrafficPage`, `AssetsPage`, `TestPlannerPage`, and `ToolchainPage`.
- [x] Verify: Engine Ruff passed; Engine Pytest `156 passed, 2 skipped` (`test_stage10_capabilities.py` added); Desktop `npx tsc --noEmit` & `npm run build` passed.

## Stage 9 — Cross-platform fixes & full IPC/UI integration (2026-12-07)
- [x] Fix Windows SHA-256 line-ending integrity bug in `EvidenceRepository.create_text_evidence` (`write_bytes` + LF normalization); `test_scanner_match_is_persisted_as_unverified_candidate` now passes on Windows.
- [x] Fix 3 root Ruff `I001` import-sorting lint errors across `src/` and `tests/`.
- [x] Wire orphaned engine capabilities into allowlisted IPC (`engine/nextrace/ipc/dispatcher.py`): `evidence.create`, `evidence.get_content`, `findings.create`, `findings.link_evidence`, `findings.duplicates`, `imports.har`, `imports.openapi`, `assets.diff`, `reports.generate`, `storage.status`, `ai.status`, `ai.configure`, `ai.test_connection`, `ai.preview`, and `ai.analyze`.
- [x] Upgrade desktop UI pages (`ProgramsPage`, `AssetsPage`, `TrafficPage`, `FindingsPage`, `ReportsPage`, `SettingsPage`, `JobsPage`) to support full scope matcher types (`domain`, `url_prefix`, `ip`, `cidr`, `scheme`, `port`), persistent HAR/OpenAPI database import with provenance, manual finding & redacted evidence creation/inspection, duplicate warnings, Asset Diff summary, authoritative engine ReportGenerator exports, consent-gated BYOK Gemini configuration/preview/analysis, and storage encryption status.
- [x] Improve `scripts/run-local-web.ps1` and `scripts/run-local-web.sh` to auto-detect `engine/.venv`, add `--data-dir` to CLI subcommands, and align packaging script versions (`0.1.1`).
- [x] Add comprehensive IPC integration tests in `engine/tests/test_ipc_full_workflow.py`.
- [x] Verify on Windows (Python 3.13.13, Node v24.16.0): Engine Ruff passed; Root Ruff passed; Engine Pytest `151 passed, 2 skipped`; Desktop `npx tsc --noEmit` & `npm run build` passed; live Local Full Mode HTTP/IPC end-to-end smoke passed.
- [ ] Remaining open items: Native Tauri Rust build (requires Cargo/Rust toolchain), Windows WFP egress backend for active scanners, and external OSINT provider catalog integrations.

## Stage 7 — Repository audit and stabilization (2026-12-02)
- [x] Inspect the working tree, repository structure, current CI workflows, and installed toolchain; dependency installations were kept in project-local environments.
- [x] Review engine, frontend, security/scope, platform packaging, tests/CI, and product documentation for evidence-backed defects and verification gaps.
- [x] Fix confirmed engine defects in wordlist extraction, HAR URL/secret handling, secret redaction, redirect credential forwarding, and scope URL canonicalization/matching; add focused regression tests.
- [x] Fix frontend stale-program/scope decisions and make finding verification evidence-gated; replace the static engine badge with a real `ping` state and explicit browser-preview status.
- [x] Correct the user guide and verification record; add the root Python package test job to CI and run browser UI smoke on pull requests; add smoke assertions for preview status and evidence-gated verification.
- [x] Verify: engine `147 passed, 1 skipped`; root Python suite `213 passed`; engine Ruff passed; desktop TypeScript/production build passed.
- [x] Browser UI smoke: installed Playwright/Chromium only inside the project, corrected the stale 10-page expectation/report index, and passed all 11 pages at desktop and mobile viewports, including the new preview-status and evidence-gating assertions.
- [x] Diagnose GitHub root-suite startup failure: `pytest-qt` could not import QtGui because runner `libEGL.so.1` was absent; add Qt/EGL/XCB runtime libraries to the root Python CI job.
- [ ] Pending: rerun the root suite on GitHub Actions after the runtime-library fix; local `./.venv/bin/python -m pytest tests -q` passed (213 tests), but no remote pass is claimed yet.
- [ ] BLOCKED: No Windows/macOS runtime test, native Tauri build, production egress-enforcement validation, or live-target scan was performed.

## Stage 8 — Security analysis capability expansion (2026-12-02)
- [x] Map requested capabilities to existing modules and identify safe, testable implementation increments; 18 capability areas were audited without modifying code during that review.
- [x] Prioritize non-invasive local/offline analyzers; first increment is local OpenAPI/HAR API Intelligence, explicitly candidate-only.
- [x] Keep this increment fully offline and file-bounded; no live checks, template refresh, or tool installation is triggered.
- [x] Add focused UI smoke coverage and user documentation; `cd apps/desktop && npm run build` passed and `PLAYWRIGHT_BROWSERS_PATH="$PWD/.playwright" node scripts/ui-smoke.mjs` passed (11 pages, desktop/mobile, including OpenAPI security alternatives, ID parameters, HAR path-template comparison, and secret redaction).
- [ ] IN_PROGRESS: Continue with the next discrete offline feature; Scope Proof, attack graph integration, passive HAR secret/error analysis, dependency/CVE intelligence, SAST/secrets/container scanning, and evidence replay remain unimplemented or partial.

### OSINT provenance (2026-12-02)
- [x] Show persisted observation source/collection time in the asset details UI; classify passive-provider observations as OSINT and preserve collector/provider provenance.
- [x] Keep every parsed result behind the backend Scope Guard; fixture tests prove out-of-scope results are not persisted and verify program-bound IPC reads and UI rendering.
- [x] Document timestamp semantics, the user's requested provider catalog, and integration limits. No live provider or target queries and no personal-data collection were part of this increment.
- [ ] TODO: Evaluate and implement the requested provider catalog: BuiltWith, Wappalyzer, Wayback Machine, crt.sh, DNSdumpster, SecurityTrails, Shodan, Censys, URLScan, ViewDNS, Netcraft, SpyOnWeb, Web-Check, Subfinder, and HTTPx; document API availability, terms, quotas, and evidence provenance per source.
- [ ] TODO: Separate passive/provider-index lookups from operations that may contact or disclose a target (URLScan submissions, mixed Web-Check/ViewDNS modules, and HTTPx). Require explicit scope/consent checks, preserve secrets from third-party submissions, and enforce egress before any active operation.

## Stage 0 — Repository discovery
- [x] Inspect current files and `git status`. (Found existing PySide6 engine and build-kit documentation/spec files).
- [x] Read `AGENT_RULES.md` and all relevant specs (`docs/PRODUCT_SPEC.md`, `docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/INTEGRATIONS.md`, `docs/GEMINI_ANALYST.md`, `docs/THREAT_MODEL.md`, `docs/UI_UX.md`, `docs/TEST_PLAN.md`, `docs/LINUX_AND_RELEASE.md`, `docs/OFFICIAL_REFERENCES.md`, `docs/GITHUB_PROJECT.md`).
- [x] Record toolchain versions and environment (Windows x64 host, Node v24.16.0, npm 11.13.0, Python 3.13.13, uv 0.13.1, google-genai 2.31.0).

## Stage 1 — Core foundation
- [x] Tauri + React + TypeScript desktop frontend scaffold in `apps/desktop/` with Dark-first styling, Lucide icons, and Tauri v2 configuration.
- [x] Python engine structure in `engine/` managed by `uv` with pyproject.toml & dependencies.
- [x] SQLite relational migrations & repository layer matching `docs/DATA_MODEL.md` (programs, scope_rules, assets, observations, jobs, tool_runs, http_exchanges, evidence, hypotheses, findings, ai_analyses, settings, audit_events) with transactions, foreign keys, and pre-migration backup.
- [x] Scope guard and canonicalization service (exact boundary matching, wildcard handling, IDN/punycode, deceptive suffix rejection, IPv4/IPv6, scheme/port, redirect re-validation).
- [x] Safe IPC protocol layer (newline-delimited JSON over stdio, allowlisted commands, bounded payloads, structured events, stderr for logs).
- [x] App data paths, rotating logs with secret redaction, and graceful shutdown signal handling.
- [x] Core UI layouts (10 primary navigation views with real loading/empty/error states).

## Stage 2 — Recon and jobs
- [x] Unified `ToolAdapter` contract (detect, version, capabilities, validate_config, build_argv, parse_output, run, health_check, cancel).
- [x] Tool registry with manifest-driven detection (`config/tool-manifest.yaml`) for Subfinder, dnsx, httpx, Katana, Nuclei, and ffuf without silent binary downloads.
- [x] Job orchestrator with state machine (`queued`, `validating_scope`, `running`, `cancelling`, `cancelled`, `completed`, `partial`, `failed`, `interrupted`), rate limits, concurrency budgets, and process-tree termination.
- [x] Normalized assets repository with deduplication, scope status classification, and observation provenance tracking.
- [x] Multi-format traffic/spec importers: HAR 1.2, OpenAPI/Swagger 2.0/3.0 YAML/JSON, raw HTTP, and JSONL with secret redaction and size bounds.
- [x] Asset diff engine comparing discovery rounds (new, missing, modified).

## Stage 2B — NEXTRACE execution completion (current request)
- [x] DONE: Connect the desktop Recon Jobs workflow to `jobs.run`; keep `jobs.preflight` as a separate no-network action. Verified by the desktop production build and engine IPC path.
- [x] DONE: Run `jobs.run` asynchronously in an engine worker so the IPC channel remains responsive during tool execution.
- [x] DONE: Add allowlisted `jobs.cancel`, persisted cancellation events, live IPC job events, and a frontend live event trail.
- [x] DONE: Persist adapter and target snapshots and add `jobs.resume` plus a Resume action for queued/interrupted jobs.
- [x] DONE: Expose explicit Asset Discovery, Endpoint Discovery, Content Discovery, and Vulnerability Checks stage selection with bounded adapter configuration.
- [x] DONE: Persist scanner candidate findings with provenance metadata and confidence without auto-verifying them. Covered by `test_scanner_match_is_persisted_as_unverified_candidate`.
- [x] DONE: Re-validate every parsed tool output before persistence; out-of-scope assets and candidate findings are rejected and recorded as redacted scope-denial events.
- [x] DONE: De-duplicate repeated scanner candidates by program, asset, category, and title while linking new Evidence to the existing finding.
- [x] DONE: Persist redacted raw tool output in the evidence vault and link its Evidence ID to each candidate finding before review. Covered by the orchestrator evidence integration test.
- [ ] IN_PROGRESS: Add opt-in Linux systemd IP allowlist enforcement with self-check and explicit target/resolver addresses; Windows WFP backend and cross-distro production validation remain TODO.
- [x] DONE: Add real adapters for all currently executable tools listed in the manifest; generic metadata-only fallback remains fail-closed for future tools.
- [x] DONE: Add integration coverage for candidate persistence and egress denial; stage routing is validated by bounded dispatcher mappings and frontend build.
- [x] DONE: Keep the dark NEXTRACE brand mark and UI copy aligned with the Dark Intelligence Workspace without fabricated operational metrics.
- [x] DONE: Add truthful motion guidance and live-panel scan styling with reduced-motion support; verified by the desktop production build.
- [x] DONE: Add deterministic, approval-gated Test Planner recommendations for in-scope assets; planner execution remains behind the existing job and Egress gates.
- [x] DONE: Add SARIF 2.1.0 report export with severity mapping and evidence/status provenance; expose it in the desktop Reports view.
- [x] DONE: Keep the UI smoke assertion aligned with the implemented `jobs.cancel` action; local smoke passed across 10 pages at desktop and mobile sizes.

## Stage 3 — Gemini Analyst (Optional BYOK)
- [x] AI provider abstraction and official `google-genai` SDK adapter.
- [x] Secure BYOK storage abstraction (OS secret store / Fernet encrypted store / development env fallback) and no-AI first-class offline mode.
- [x] User consent, context preview, and token/data redaction pipeline before dispatching requests.
- [x] Structured output schemas (Target Overview, Finding Explanation, Correlation, Next-Test Plan, Report Draft).
- [x] Evidence citation validation (verifies all cited `evidence_ids` strictly exist in local database; flags or strips hallucinations).
- [x] Prompt injection defense (treats all target content as untrusted quoted data; restricts AI from executing commands or mutating scope).
- [x] Mock AI provider for offline/CI automated testing.

## Stage 4 — Findings, Evidence & Reports
- [x] Finding lifecycle state machine (`candidate` -> `needs_review` -> `verified` / `false_positive` / `accepted_risk` -> `fixed` / `reopened`) with mandatory human review for verification.
- [x] Confidence calculation (independent from severity) and similarity-assisted duplicate suggestion engine.
- [x] Evidence vault with SHA-256 integrity hashing and local file blob management.
- [x] Multi-format assessment report exporter: Markdown, standalone responsive HTML (with CSS/XSS protection), sanitized JSON, and CSV (with formula injection defense).
- [x] Redaction preview and verification before report export.

## Stage 5 — Release readiness
- [x] Rust/Tauri v2 host configuration in `apps/desktop/src-tauri` with sidecar lifecycle supervision.
- [x] GitHub Actions CI workflows for linting, typechecking, testing, and security auditing across Frontend and Engine.
- [x] Linux x86_64 packaging scripts (.deb, AppImage) and PyInstaller sidecar bundling recipe.
- [x] Third-party license inventory, SBOM generation, and notices.
- [x] Comprehensive documentation: README, CONTRIBUTING, SECURITY, CHANGELOG, and known limitations.
- [x] Test verification run recorded in `docs/TEST_RESULTS.md`.

## Latest verified test run
- Date: 2026-12-02
- Environment: Ubuntu Sandbox, Python 3.12.3, Node/npm with Vite 5.4.21.
- Engine: `ruff check nextrace tests` passed; `python3 -m pytest tests -q` = **110 passed, 1 skipped**; `python3 -m compileall -q nextrace` passed.
- Desktop frontend: `npm run build` (`tsc && vite build`) passed.
- Desktop UI smoke: `node scripts/ui-smoke.mjs` passed with 10 pages at desktop and mobile sizes; screenshots written to `apps/desktop/artifacts/ui/`.
- Tauri source: `cargo fmt -- --check` passed. A GitHub Rust failure was traced to `Arc::clone` being called on a plain Tokio mutex in `EngineSupervisor`; the field is now shared through `Arc<Mutex<...>>`. Local `cargo check` is blocked by missing sandbox GTK/Pango/Cairo development packages, so GitHub CI remains the authoritative compile check for this fix.
- Repository hygiene: `git diff --check` passed after the changes; `cargo fmt -- --check` also passed.
- Status: Opt-in Linux systemd Egress backend and self-check are implemented; Windows WFP and cross-distro production validation remain open. Active jobs stay fail-closed unless the configured backend verifies successfully.


## Stage 2C — Brand refresh (2026-12-02)
- [x] Replace frontend wolf mark and favicon with supplied NexTrace identity assets; retain full SVG/PNG pack in `brand-assets/`.
- [x] Update primary frontend accent tokens and dashboard highlights to `#FF3B30`; preserve distinct semantic success/warning/error states.
- [x] Rebuild animated README hero around the supplied wolf mark, sprint lane, finish gate, and rotating workflow emphasis.
- [x] Capture and embed an actual dashboard preview; screenshot reflects the real empty state without fabricated records.
- [x] Verify: `cd apps/desktop && npm run build` passed after the final styling changes.
- [ ] UI smoke could not run: its `playwright` package is not installed in `apps/desktop` (`ERR_MODULE_NOT_FOUND`).
- [ ] Python suites could not run: `pytest` is not installed in the sandbox Python environment. No test dependencies were installed as part of this visual-only task.
- [x] `git diff --check` passed; visual smoke performed by opening Vite in headless Chromium and capturing the real dashboard.

## Stage 6 — Standards, coverage, recon and automation (2026-12-02)
- [x] Implement persistent curated OWASP WSTG 4.2 / ASVS 5.0.0 controls, per-item tested status, and program-bound finding/evidence links; coverage counts only linked evidence/findings.
- [x] Add conservative CWE / OWASP Top 10 mappings to triage and report serialization; do not infer ATT&CK from vulnerability labels alone.
- [x] Add a live coverage map with `untested`, `tested-but-uncovered`, and evidence-backed `covered` states.
- [x] Add scope-gated offline AWS/Azure/GCP storage/function/registry name candidates; no DNS, HTTP, or cloud API checks, all results unverified.
- [x] Add bounded local wordlist generation from user-selected JS/URL text content; no network fetching.
- [x] Add read-only JSON CLI commands for programs/assets/findings/coverage, scoped cloud candidates, and local-file wordlists.
- [x] Add `docs/STANDARDS_AND_RECON.md`, update README and CHANGELOG with limitations, and add integration/CLI tests.
- [ ] Full pytest/Ruff verification remains unavailable in this sandbox; see actual outcomes below before treating the test suite as passed.

### Standards backend implementation
- [x] Inspect `AGENT_RULES.md`, SQLite migrations/repositories, IPC conventions, and working tree; keep UI, dispatcher, and reports untouched.
- [x] Add curated OWASP WSTG/ASVS catalog, persistent checklist/link migration and project-bound reference validation with evidence-derived coverage.
- [x] Add `engine/tests/test_standards_coverage.py`; dependency-free compile/migration/link/coverage smoke passed. Pytest and Ruff unavailable (`No module named pytest`; no `ruff` executable), so unit suite could not run. IPC/UI/report wiring remains for integration owner.

### Finding taxonomy classifier (2026-12-02)
- [x] Added deterministic, report-time CWE / OWASP Top 10 rules using only category, title, and descriptive finding fields; unmatched cases remain empty and ATT&CK is deliberately not inferred from vulnerability-only records.
- [x] Serialized computed taxonomy into Markdown, HTML, JSON, CSV, and SARIF report outputs; no storage migration, React UI, or IPC dispatcher changes.
- [x] Added taxonomy to Findings IPC/UI, including mapping rationale/confidence and explicit explanation for empty ATT&CK mappings.
- [x] Added program ownership and scope IPC integration tests for checklist links, cloud candidates, and wordlists; added CLI tests for scoped candidates/local inputs.
- [x] Verification: `cd apps/desktop && npm run build` passed; `python3 -m compileall -q nextrace tests` passed; temporary-DB engine smoke passed for migrations 1/2, evidence-backed coverage, cross-program denial, scoped candidates, local-only wordlist and conservative taxonomy.
- [ ] `python3 -m pytest ...` could not run: `pytest` is not installed (`No module named pytest`). `ruff` is also unavailable. No packages were installed.
- [x] CLI command smoke passed for scoped candidates, local wordlist, denied out-of-scope, and rejected remote file URLs; the isolated CLI import used a minimal config stub because PyYAML is absent. Standard CLI/module import is therefore not environment-verified.
- [x] Request-size review: IPC max message is 10 MiB; selected-file wordlist handler limits to 20 files and 512 KiB inline content; local generator enforces file/word bounds.
- [x] Final `git diff --check` and desktop production build passed; feature work is being committed and pushed to `main` as this delivery step.

## Stage 15 — Cloud IAM/Terraform, CI/CD Supply-Chain, Web Surface (SSRF/Redirect/Cache/Desync) & Expanded Attack Chains
- [x] Added offline Cloud IAM / Storage Policy / Terraform Misconfiguration Auditor (`engine/nextrace/analysis/cloud_iam_auditor.py`) + IPC `analysis.cloud_iam_audit`.
- [x] Added offline CI/CD Workflow & Supply-Chain Auditor (`engine/nextrace/analysis/cicd_auditor.py`) for GitHub Actions Pwn Requests, expression injection, unpinned actions, `write-all` tokens, and `package.json` hooks + IPC `analysis.cicd_audit`.
- [x] Added passive Web Surface Auditor (`engine/nextrace/analysis/web_surface_auditor.py`) for SSRF sinks, Open Redirects, Web Cache Poisoning/Deception, Host-Header reset surfaces, and CL+TE HTTP Desync ambiguity + IPC `analysis.web_surface_audit` + automatic live response header integration in `LiveSecurityAuditor`.
- [x] Expanded `synthesize_attack_chains` (`engine/nextrace/analysis/correlation_engine.py`) to 8 multi-step attack chains with category breakdown.
- [x] Integrated interactive UI audit panels into `apps/desktop/src/pages/TrafficPage.tsx` and added `engine/tests/test_stage15_cloud_cicd_web_surface.py`.

## Stage 16 — Real Live-Scan Runtime Fixes & Deep Auto-Chaining
- [x] Fixed `HardenedHttpClient` runtime wiring in `LiveSecurityAuditor` and `ScopedReplayLab` (`scope_rules`, `timeout`, `data` body arg, `__enter__`/`__exit__`, `.content` alias).
- [x] Added private/loopback host guard in `SmartAssessmentPipeline` so public OSINT providers are never queried for `127.0.0.1` / RFC1918 targets.
- [x] Upgraded `LiveSecurityAuditor` to automatically chain `audit_api_schema_deep` on discovered OpenAPI specs, parse `robots.txt` sensitive paths, probe `.js.map` source maps, and run passive JWT checks.
- [x] Added `urls` payload support in `_cmd_lab_auth_matrix_batch` and `run_live_audit`/`run_osint` aliases in `_cmd_pipeline_run`.
- [x] Added real unmocked localhost E2E integration test (`engine/tests/test_stage16_live_end_to_end.py`).

## Stage 17 — Same-Origin Link & Form Crawler, DNS/Email Security (SPF/DMARC/CAA), Automatic TLS Posture & Remediation Guidance
- [x] Added DNS & Email Security Posture Auditor (`engine/nextrace/analysis/dns_email_auditor.py`) for SPF, DMARC, and CAA checks + IPC `analysis.dns_email_audit`.
- [x] Added bounded Same-Origin Link & Form Discovery Crawler inside `LiveSecurityAuditor` (`engine/nextrace/http/live_auditor.py`) detecting missing CSRF tokens on state-changing forms, HTTP password forms, and stack-trace/SQL error leakage.
- [x] Chained automatic TLS Certificate/Cipher Posture and DNS/Email Security checks into `LiveSecurityAuditor` and populated actionable `remediation_md` on every generated finding.
- [x] Added `engine/tests/test_stage17_crawler_dns_remediation.py`.

## Stage 18 — 4-Phase Roadmap Completion (DNS/IP/ASN Intel, Parameter Discovery, Sitemap Extraction & CVSS v3.1)
- [x] Added built-in pure-Python DNS resolver & IP/ASN Intelligence enricher (`engine/nextrace/osint/ip_asn_intel.py`) + IPC `osint.ip_asn_intel`.
- [x] Added passive Parameter Discovery & Risk-Bucket Classifier (`engine/nextrace/analysis/param_discovery.py`) + IPC `analysis.param_discovery` and safe `sitemap.xml` `<loc>` URL extraction in `LiveSecurityAuditor`.
- [x] Added official FIRST CVSS v3.1 Base Score Calculator & Vector Serializer (`engine/nextrace/findings/cvss.py`) + IPC `findings.cvss` + automatic CVSS v3.1 integration in Markdown & JSON reports.
- [x] Added `engine/tests/test_stage18_roadmap_completion.py`.
