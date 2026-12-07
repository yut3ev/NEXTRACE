export interface Program {
  id: string;
  name: string;
  policy_url?: string;
  description?: string;
  created_at: string;
}

export interface ScopeRule {
  id: string;
  program_id: string;
  rule_type: "include" | "exclude";
  matcher_type: "domain" | "url_prefix" | "ip" | "cidr";
  pattern: string;
  scheme?: string;
  port?: number;
  wildcard: boolean;
  notes?: string;
}

export interface ScopeDecision {
  is_in_scope: boolean;
  status: "in_scope" | "out_of_scope" | "unknown";
  canonical_host: string;
  canonical_path: string;
  matched_rule_id?: string;
  denial_reason?: string;
}

export interface Asset {
  id: string;
  program_id: string;
  asset_type: "domain" | "subdomain" | "ip" | "url" | "endpoint" | "service";
  canonical_value: string;
  display_value: string;
  scope_status: "in_scope" | "out_of_scope" | "unknown";
  importance: number;
  created_at: string;
  first_seen_at?: string;
}

export interface AssetObservation {
  id: string;
  asset_id: string;
  source_type: string;
  source_name: string;
  tool_version?: string;
  job_id?: string;
  observed_at: string;
  confidence: number;
  summary_json: Record<string, unknown>;
  raw_evidence_id?: string;
}

export interface Job {
  id: string;
  program_id: string;
  job_type: string;
  status: "queued" | "validating_scope" | "running" | "cancelling" | "cancelled" | "completed" | "partial" | "failed" | "interrupted";
  config_json: Record<string, any>;
  summary_json: Record<string, any>;
  created_at: string;
}

export interface JobEvent {
  id: string;
  job_id: string;
  timestamp: string;
  level: "debug" | "info" | "warning" | "error" | string;
  event_type: string;
  message_safe: string;
  details_redacted_json?: Record<string, unknown>;
}

export interface JobLiveEvent {
  event_id: string;
  job_id?: string;
  event_type: string;
  payload: {
    level?: string;
    message_safe?: string;
    details_redacted_json?: Record<string, unknown>;
    timestamp?: string;
  };
  timestamp: string;
}

export interface Finding {
  id: string;
  program_id: string;
  asset_id?: string;
  title: string;
  category: string;
  severity: "unrated" | "info" | "low" | "medium" | "high" | "critical";
  confidence: "low" | "medium" | "high" | "confirmed";
  status: "candidate" | "needs_review" | "verified" | "false_positive" | "accepted_risk" | "fixed" | "reopened";
  impact?: string;
  actual_behavior?: string;
  expected_behavior?: string;
  reproduction_steps_md?: string;
  remediation_md?: string;
  evidence_ids: string[];
  taxonomy?: FindingTaxonomy;
}

export interface FindingTaxonomy {
  cwe: Array<{ id: string; title: string; url: string }>;
  owasp_top_10: Array<{ id: string; title: string; url: string }>;
  mitre_attack: Array<{ id: string; title: string; url: string }>;
  rationale: string;
  confidence: string;
  references: string[];
}

export interface StandardsChecklistItem {
  id: string;
  program_id: string;
  control_id: string;
  standard: string;
  version: string;
  title: string;
  url: string;
  status: "untested" | "tested";
  note: string;
  evidence_ids: string[];
  finding_ids: string[];
  coverage: "untested" | "tested-but-uncovered" | "covered";
}

export interface EvidenceSummary {
  id: string;
  title: string;
  evidence_type: string;
  created_at: string;
}

export interface EvidenceDetail extends EvidenceSummary {
  content_sha256: string;
  size_bytes: number;
  redaction_state: string;
  content: string;
}

export interface DuplicateSuggestion {
  finding_id: string;
  target_duplicate_id: string;
  similarity_score: number;
  reason: string;
}

export interface GeneratedReport {
  format: "markdown" | "html" | "json" | "csv" | "sarif";
  filename: string;
  mime_type: string;
  content: string;
  counts: { assets: number; findings: number; verified: number; evidence: number };
}

export interface AIStatus {
  configured: boolean;
  key_storage: string;
  model_id: string;
  offline_mode: boolean;
}

export interface AIConsentPreview {
  analysis_type: string;
  target_summary: string;
  redacted_evidence_snippets: Array<Record<string, unknown>>;
  available_evidence_ids: string[];
  estimated_tokens: number;
  user_consent_granted: boolean;
}

export interface AIAnalysisOutput {
  analysis_type: string;
  summary: string;
  facts: Array<{ claim: string; evidence_ids: string[]; confidence: number }>;
  hypotheses: Array<{ claim: string; supporting_evidence_ids: string[]; confidence: string; verification_needed: string[] }>;
  suggested_next_steps: Array<{ title: string; purpose: string; active_or_passive: string; requires_user_confirmation: boolean }>;
  limitations: string[];
  report_draft?: string | null;
}

export interface StorageStatus {
  configured: boolean;
  db_path?: string;
  encrypted: boolean;
  sqlcipher_available: boolean;
  keyring_available: boolean;
}

export interface AssetDiffResult {
  new_assets: Asset[];
  missing_assets: Asset[];
  retained_assets: Asset[];
  summary: {
    prior_count: number;
    current_count: number;
    new_count: number;
    missing_count: number;
    retained_count: number;
    measurement_quality_note: string;
  };
}

export interface OSINTProvider {
  id: string;
  title: string;
  requires_key: boolean;
  key_configured: boolean;
  ready: boolean;
  passive_only: boolean;
  description: string;
  docs_url: string;
}

export interface OSINTQueryResult {
  domain: string;
  persisted_count: number;
  rejected_out_of_scope: number;
  providers: Array<{ provider: string; status: string; error?: string; in_scope: number; rejected: number }>;
  results: Array<{ provider: string; asset_type: string; value: string; scope_status: string }>;
  notice: string;
}

export interface JSAnalysisResult {
  files_analyzed: number;
  endpoints: string[];
  websockets: string[];
  graphql_operations: string[];
  sourcemaps: Array<{ file: string; reference: string }>;
  internal_hosts: string[];
  secret_candidates: Array<{ file: string; line: number; kind: string; severity: string; preview_redacted: string; status: string }>;
  persisted_assets: number;
  created_candidate_findings: number;
  notice: string;
}

export interface HARAuditResult {
  entries_audited: number;
  issue_count: number;
  issues: Array<{ kind: string; severity: string; title: string; url: string; detail: string; status: string }>;
  created_candidate_findings: number;
  notice: string;
}

export interface TechFingerprintResult {
  technologies: Array<{ name: string; category: string; version: string; signals: string[] }>;
  count: number;
  persisted_assets: number;
}

export interface AuthCompareResult {
  method: string;
  url_redacted: string;
  canonical_host: string;
  results: Array<{ label: string; status_code: number; content_length: number; headers_redacted: Record<string, string>; body_preview_redacted: string }>;
  comparisons: Array<{
    baseline: string;
    compared: string;
    status_same: boolean;
    baseline_status: number;
    compared_status: number;
    length_delta_bytes: number;
    body_similarity: number;
    review_signal: string;
  }>;
  evidence_id?: string | null;
  notice: string;
}

export interface SurfaceGraphResult {
  program_id: string;
  nodes: Array<{ id: string; kind: string; label: string; meta: Record<string, unknown> }>;
  edges: Array<{ source: string; target: string; relation: string }>;
  summary: { total_nodes: number; total_edges: number; by_kind: Record<string, number> };
}

export interface CVEMatchResult {
  components_evaluated: number;
  catalog_size: number;
  match_count: number;
  kev_count: number;
  hypotheses: Array<{
    cve: string;
    package: string;
    detected_version: string;
    fixed_version: string;
    severity: string;
    cisa_kev: boolean;
    source: string;
    summary: string;
    status: string;
  }>;
  notice: string;
}

export interface EgressStatus {
  platform: string;
  configured_backend: string;
  active_allowed: boolean;
  enforcement: string;
  reason: string;
  supported_backends: string[];
}

export interface PipelineStageResult {
  stage: number;
  name: string;
  status: "completed" | "skipped" | "blocked" | string;
  detail: string;
}

export interface AttackChainItem {
  id: string;
  title: string;
  severity: string;
  steps: string[];
  finding_ids: string[];
  verification_priority: string;
}

export interface PipelineIntelligenceSummary {
  program_id: string;
  program_name: string;
  posture_score?: number;
  counts: {
    total_assets: number;
    in_scope_assets: number;
    technologies: number;
    findings: number;
    verified_findings: number;
    cve_hypotheses: number;
    cisa_kev_alerts: number;
    planned_tests: number;
    attack_chains?: number;
  };
  prioritized_targets: Array<{
    asset_id: string;
    asset_type: string;
    value: string;
    priority_score: number;
    reasons: string[];
    recommended_actions: string[];
  }>;
  cve_hypotheses: CVEMatchResult["hypotheses"];
  attack_chains?: AttackChainItem[];
  smart_test_matrix: Array<{
    asset_id: string;
    asset_value: string;
    test_id: string;
    title: string;
    stage: string;
    tool_id: string;
    priority: number;
  }>;
  graph_summary: { total_nodes: number; total_edges: number; by_kind: Record<string, number> };
}

export interface SmartPipelineRunResult {
  job_id: string;
  status: string;
  target: string;
  stages: PipelineStageResult[];
  intelligence: PipelineIntelligenceSummary;
}

export interface ToolStatus {
  id: string;
  title: string;
  executable: string;
  status: "installed" | "missing" | "incompatible";
  detected_version: string;
  is_healthy: boolean;
  health_message: string;
  official_homepage?: string;
  docs_url?: string;
  active_by_default: boolean;
  network_activity: string;
  execution_supported?: boolean;
  network_scope_enforcement?: string;
  egress_enforced?: boolean;
  requires_external_egress_control?: boolean;
  active_execution_allowed?: boolean;
  execution_blocked_reason?: string | null;
}

class IPCClient {
  private isTauriAvailable(): boolean {
    return typeof window !== "undefined" && (window as any).__TAURI_INTERNALS__ !== undefined;
  }

  private isLocalWebMode(): boolean {
    return typeof window !== "undefined" && window.location.protocol.startsWith("http") && this.localWebToken() !== "";
  }

  isEngineConnectedMode(): boolean {
    return this.isTauriAvailable() || this.isLocalWebMode();
  }

  private localWebToken(): string {
    if (typeof window === "undefined") return "";
    return new URLSearchParams(window.location.search).get("token") || "";
  }

  async sendCommand<T>(command: string, payload: Record<string, any> = {}): Promise<T> {
    const requestId = `req-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
    
    if (this.isTauriAvailable()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return await invoke<T>("ipc_command", { requestId, command, payload });
    }

    if (this.isLocalWebMode()) {
      const response = await fetch("/api/ipc", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-NEXTRACE-Token": this.localWebToken(),
        },
        body: JSON.stringify({ protocol_version: "1.0", request_id: requestId, command, payload }),
      });
      const envelope = await response.json() as { success?: boolean; data?: T; error?: { message?: string } };
      if (!response.ok || !envelope.success) {
        throw new Error(envelope.error?.message || `Local engine request failed (${response.status})`);
      }
      return envelope.data as T;
    }

    // Fallback: Local storage & memory simulation for development/testing
    return this.mockDispatcher<T>(command, payload);
  }

  async subscribeToJobEvents(handler: (event: JobLiveEvent) => void): Promise<() => void> {
    if (this.isLocalWebMode()) {
      const source = new EventSource(`/api/events?token=${encodeURIComponent(this.localWebToken())}`);
      source.addEventListener("job", (event) => {
        try {
          handler(JSON.parse((event as MessageEvent).data) as JobLiveEvent);
        } catch {
          // Ignore malformed event frames; command responses remain authoritative.
        }
      });
      return () => source.close();
    }
    if (!this.isTauriAvailable()) return () => undefined;
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<JobLiveEvent>("nextrace://job-event", (event) => handler(event.payload));
    return unlisten;
  }

  private mockDispatcher<T>(command: string, payload: Record<string, any>): T {
    // In-memory/localStorage mock when previewing in browser
    const storageKey = `nextrace_mock_${command.split(".")[0]}`;
    const raw = localStorage.getItem(storageKey);
    let items: any[] = raw ? JSON.parse(raw) : [];

    if (command === "ping") {
      return { pong: true, mode: "browser_preview" } as unknown as T;
    }

    if (command === "programs.list") {
      // Browser preview starts empty; never seed a fictional customer/program.
      return items as unknown as T;
    }

    if (command === "assets.list" || command === "findings.list" || command === "jobs.list") {
      // Browser preview reads only explicitly stored local records; it never fabricates data.
      return items.filter((item: any) => item.program_id === payload.program_id) as unknown as T;
    }

    if (command === "assets.observations") {
      const assets = JSON.parse(localStorage.getItem("nextrace_mock_assets") || "[]");
      const asset = assets.find((item: any) => item.id === payload.asset_id && item.program_id === payload.program_id);
      if (!asset) return [] as unknown as T;
      const observations = JSON.parse(localStorage.getItem("nextrace_mock_asset_observations") || "[]");
      return observations.filter((item: any) => item.asset_id === payload.asset_id) as unknown as T;
    }

    if (command === "planner.plan") {
      // Browser preview has no authoritative engine scope or planner state.
      // Return an empty plan rather than inventing recommendations or raising a page error.
      return [] as unknown as T;
    }

    if (command === "jobs.list_events") {
      // Event fixtures are opt-in browser-preview data, separate from the jobs collection.
      const events = JSON.parse(localStorage.getItem("nextrace_mock_job_events") || "[]");
      return events.filter((event: any) => event.job_id === payload.job_id) as unknown as T;
    }

    if (command === "programs.create") {
      const newProg: Program = {
        id: `p-${Date.now()}`,
        name: payload.name,
        policy_url: payload.policy_url,
        description: payload.description,
        created_at: new Date().toISOString(),
      };
      items.unshift(newProg);
      localStorage.setItem(storageKey, JSON.stringify(items));
      return newProg as unknown as T;
    }

    if (command === "scope.list") {
      const rules = JSON.parse(localStorage.getItem("nextrace_mock_rules") || "[]");
      return rules.filter((r: any) => r.program_id === payload.program_id) as unknown as T;
    }

    if (command === "scope.create_rule") {
      const rules = JSON.parse(localStorage.getItem("nextrace_mock_rules") || "[]");
      const newRule: ScopeRule = {
        id: `rule-${Date.now()}`,
        program_id: payload.program_id,
        rule_type: payload.rule_type || "include",
        matcher_type: payload.matcher_type || "domain",
        pattern: payload.pattern,
        wildcard: !!payload.wildcard,
        notes: payload.notes,
      };
      rules.push(newRule);
      localStorage.setItem("nextrace_mock_rules", JSON.stringify(rules));
      return newRule as unknown as T;
    }

    if (command === "scope.evaluate") {
      const rawTarget = String(payload.target || "");
      let host = "";
      try { host = new URL(rawTarget.includes("://") ? rawTarget : "https://" + rawTarget).hostname.toLowerCase(); } catch { /* invalid input remains unknown */ }
      return { is_in_scope: false, status: "unknown", canonical_host: host, canonical_path: "/", denial_reason: "Browser preview does not execute the real ScopeGuard. Open Tauri for an authoritative decision." } as unknown as T;
    }

    if (command === "tools.registry") {
      return [] as unknown as T;
    }

    if (command === "evidence.list") {
      const evidence = JSON.parse(localStorage.getItem("nextrace_mock_evidence") || "[]");
      return evidence.filter((item: any) => item.program_id === payload.program_id) as unknown as T;
    }

    if (command === "findings.duplicates") {
      return [] as unknown as T;
    }

    if (command === "ai.status") {
      return { configured: false, key_storage: "browser_preview", model_id: "gemini-2.5-flash", offline_mode: true } as unknown as T;
    }

    if (command === "storage.status") {
      return { configured: false, encrypted: false, sqlcipher_available: false, keyring_available: false } as unknown as T;
    }

    if (command === "osint.providers") {
      return [] as unknown as T;
    }

    if (command === "egress.status") {
      return {
        platform: "browser_preview",
        configured_backend: "none",
        active_allowed: false,
        enforcement: "unavailable",
        reason: "Browser preview has no local engine process.",
        supported_backends: ["systemd (Linux)", "windows_firewall (Windows Admin)", "local_lab (Loopback/RFC1918 only)"],
      } as unknown as T;
    }

    if (command === "graph.surface") {
      return { program_id: payload.program_id || "", nodes: [], edges: [], summary: { total_nodes: 0, total_edges: 0, by_kind: {} } } as unknown as T;
    }

    if (command === "pipeline.summary") {
      return {
        program_id: payload.program_id || "",
        program_name: "Browser Preview",
        counts: { total_assets: 0, in_scope_assets: 0, technologies: 0, findings: 0, verified_findings: 0, cve_hypotheses: 0, cisa_kev_alerts: 0, planned_tests: 0 },
        prioritized_targets: [],
        cve_hypotheses: [],
        smart_test_matrix: [],
        graph_summary: { total_nodes: 0, total_edges: 0, by_kind: {} },
      } as unknown as T;
    }

    throw new Error(`Command "${command}" is unavailable in browser preview. Run Local Full Mode or the Tauri desktop app to use the engine.`);
  }
}

export const ipc = new IPCClient();

export interface DatabaseBackupResult {
  path: string;
  size_bytes: number;
  encrypted: boolean;
  integrity: "ok";
}
