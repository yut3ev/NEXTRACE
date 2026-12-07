import React, { useEffect, useState } from "react";
import { Shield, Globe, Bug, PlayCircle, ArrowRight, LockKeyhole, Radar, FileCheck2, Zap, CheckCircle2, AlertTriangle } from "lucide-react";
import {
  Asset,
  Finding,
  Job,
  PipelineIntelligenceSummary,
  Program,
  ScopeRule,
  SmartPipelineRunResult,
  ipc,
} from "../services/ipc";

interface OverviewPageProps {
  program?: Program;
  assets: Asset[];
  findings: Finding[];
  jobs: Job[];
  onNavigate: (tab: string) => void;
  onRefreshData?: () => void;
}

const workspaceNotes = [
  "Every job target is checked against the selected program scope before execution.",
  "Imported HAR and OpenAPI files are parsed locally; importing does not contact a target.",
  "Only evidence recorded in this workspace is included in assessment reports.",
  "External scanner execution depends on an installed adapter and available egress enforcement.",
];

export const OverviewPage: React.FC<OverviewPageProps> = ({
  program,
  assets,
  findings,
  jobs,
  onNavigate,
  onRefreshData,
}) => {
  const [noteIndex, setNoteIndex] = useState(0);
  const [targetDomain, setTargetDomain] = useState("");
  const [includeActive, setIncludeActive] = useState(false);
  const [activeApproved, setActiveApproved] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [useLiveOsv, setUseLiveOsv] = useState(false);
  const [pipelineBusy, setPipelineBusy] = useState(false);
  const [pipelineError, setPipelineError] = useState("");
  const [pipelineResult, setPipelineResult] = useState<SmartPipelineRunResult | null>(null);
  const [intelligence, setIntelligence] = useState<PipelineIntelligenceSummary | null>(null);

  const inScopeCount = assets.filter((asset) => asset.scope_status === "in_scope").length;
  const verifiedFindings = findings.filter((finding) => finding.status === "verified").length;
  const runningJobs = jobs.filter((job) => job.status === "running" || job.status === "validating_scope").length;

  useEffect(() => {
    const timer = window.setInterval(() => setNoteIndex((current) => (current + 1) % workspaceNotes.length), 5200);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    setPipelineResult(null);
    setPipelineError("");
    if (!program?.id) {
      setIntelligence(null);
      setTargetDomain("");
      return;
    }
    ipc
      .sendCommand<PipelineIntelligenceSummary>("pipeline.summary", { program_id: program.id })
      .then((res) => setIntelligence(res))
      .catch(() => setIntelligence(null));

    ipc
      .sendCommand<ScopeRule[]>("scope.list", { program_id: program.id })
      .then((rules) => {
        const firstDomain = rules.find((r) => r.rule_type === "include" && r.matcher_type === "domain");
        if (firstDomain) setTargetDomain(firstDomain.pattern.replace(/^\*\./, "").trim().toLowerCase());
      })
      .catch(() => undefined);
  }, [program?.id, assets.length, findings.length]);

  const handleLaunchPipeline = async () => {
    if (!program?.id || !targetDomain.trim() || pipelineBusy) return;
    setPipelineBusy(true);
    setPipelineError("");
    try {
      const res = await ipc.sendCommand<SmartPipelineRunResult>("pipeline.run", {
        program_id: program.id,
        target: targetDomain.trim(),
        include_active: includeActive,
        active_approved: includeActive && activeApproved,
        allow_private_networks: allowPrivate,
        use_live_osv: useLiveOsv,
        run_subfinder: true,
      });
      setPipelineResult(res);
      setIntelligence(res.intelligence);
      onRefreshData?.();
    } catch (err) {
      setPipelineError(err instanceof Error ? err.message : "Smart Assessment Pipeline failed.");
    } finally {
      setPipelineBusy(false);
    }
  };

  return (
    <div className="page-body overview-page">
      <section className="overview-hero">
        <div className="overview-hero-copy">
          <div className="eyebrow"><span className="hero-orbit" /> NEXTRACE / SECURITY RESEARCH WORKSPACE</div>
          <h1>See the surface.<br /><span>Verify the boundary.</span></h1>
          <p>One evidence-led workspace for authorized reconnaissance, access-control testing, and clear assessment reporting.</p>
          <div className="workspace-briefing" aria-live="polite" aria-atomic="true">
            <span className="workspace-briefing-label">WORKSPACE NOTE</span>
            <span key={noteIndex} className="workspace-briefing-text">{workspaceNotes[noteIndex]}</span>
          </div>
        </div>
        <div className="hero-emblem" aria-hidden="true"><div className="hero-ring hero-ring-one"/><div className="hero-ring hero-ring-two"/><img src="/nextrace-mark.svg" alt=""/><span className="hero-emblem-core"/></div>
        <div className="hero-foot"><span>ACTIVE PROGRAM</span><strong>{program?.name || "No program selected"}</strong><button className="hero-link" onClick={() => onNavigate("programs")}>Configure scope <ArrowRight size={14}/></button></div>
      </section>

      <div className="overview-section-heading"><div><span className="section-kicker">LIVE WORKSPACE RECORDS</span><h2>Command Center</h2></div><span className="record-stamp">LOCAL DATA · NO TELEMETRY</span></div>
      <div className="overview-metrics">
        <div className="card metric-card"><div className="metric-top"><span>Discovered assets</span><Globe size={17}/></div><strong>{assets.length}</strong><small>{inScopeCount} recorded in scope</small></div>
        <div className="card metric-card"><div className="metric-top"><span>Assessment findings</span><Bug size={17}/></div><strong>{findings.length}</strong><small>{verifiedFindings} human-verified</small></div>
        <div className="card metric-card"><div className="metric-top"><span>Recon operations</span><PlayCircle size={17}/></div><strong>{jobs.length}</strong><small>{runningJobs} currently active</small></div>
        <div className="card metric-card metric-policy"><div className="metric-top"><span>CVE / KEV Alerts</span><Shield size={17}/></div><strong>{intelligence?.counts.cve_hypotheses ?? 0}</strong><small>{intelligence?.counts.cisa_kev_alerts ?? 0} CISA KEV priority</small></div>
      </div>

      {/* Smart Multi-Stage Assessment Pipeline Launcher */}
      <section className="card" style={{ marginBottom: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", marginBottom: "0.75rem" }}>
          <div>
            <span className="section-kicker">AUTOMATED 5-STAGE ORCHESTRATOR</span>
            <h3 style={{ display: "flex", alignItems: "center", gap: "0.45rem", fontSize: "1.05rem", marginTop: "0.15rem" }}>
              <Zap size={17} color="var(--accent)" /> Smart Assessment Pipeline
            </h3>
          </div>
          <span className="badge badge-in-scope">Scope-Locked · Evidence-Led</span>
        </div>
        <p style={{ fontSize: "0.82rem", color: "var(--text-secondary)", marginBottom: "0.85rem" }}>
          Chains Scope Lock → Multi-Source Passive OSINT &amp; Subfinder → Built-in Live Security Auditor (CORS, Headers, Cookies, Tech, OpenAPI, JS) + External Adapters → OSV.dev/CISA KEV &amp; Priority Ranking.
        </p>

        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.6rem", alignItems: "center" }}>
          <input
            type="text"
            className="form-input"
            placeholder={program ? "In-scope target (e.g. example.com)" : "Select or create a program first"}
            value={targetDomain}
            onChange={(e) => setTargetDomain(e.target.value)}
            disabled={!program || pipelineBusy}
            style={{ flex: "1 1 220px", minWidth: "160px" }}
          />
          <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", fontSize: "0.8rem", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={includeActive}
              onChange={(e) => {
                setIncludeActive(e.target.checked);
                if (!e.target.checked) setActiveApproved(false);
              }}
              disabled={!program || pipelineBusy}
            />
            Include Active Probing
          </label>
          {includeActive && (
            <>
              <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", fontSize: "0.8rem", color: "var(--warning)", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={activeApproved}
                  onChange={(e) => setActiveApproved(e.target.checked)}
                  disabled={pipelineBusy}
                />
                Approve active audit (Built-in Python Auditor + allowed tools)
              </label>
              <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", fontSize: "0.8rem", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={allowPrivate}
                  onChange={(e) => setAllowPrivate(e.target.checked)}
                  disabled={pipelineBusy}
                />
                Local Lab IPs
              </label>
            </>
          )}
          <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", fontSize: "0.8rem", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={useLiveOsv}
              onChange={(e) => setUseLiveOsv(e.target.checked)}
              disabled={!program || pipelineBusy}
            />
            Live OSV.dev &amp; CISA KEV
          </label>
          <button
            className="btn btn-primary"
            onClick={() => void handleLaunchPipeline()}
            disabled={!program || !targetDomain.trim() || pipelineBusy}
          >
            <Zap size={15} /> {pipelineBusy ? "Running 5-Stage Pipeline…" : "Launch Smart Assessment"}
          </button>
        </div>

        {pipelineError && <div className="notice notice-error" role="alert" style={{ marginTop: "0.75rem" }}>{pipelineError}</div>}

        {pipelineResult && (
          <div style={{ marginTop: "1rem", display: "grid", gap: "0.5rem" }}>
            {pipelineResult.stages.map((st) => (
              <div
                key={st.stage}
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  gap: "0.5rem",
                  padding: "0.55rem 0.75rem",
                  background: "var(--bg-primary)",
                  borderRadius: "var(--radius-sm)",
                  border: "1px solid var(--border)",
                  fontSize: "0.8rem",
                }}
              >
                {st.status === "completed" ? (
                  <CheckCircle2 size={14} color="var(--success)" />
                ) : (
                  <AlertTriangle size={14} color="var(--warning)" />
                )}
                <strong>Stage {st.stage}: {st.name}</strong>
                <span className={`badge ${st.status === "completed" ? "badge-in-scope" : st.status === "blocked" ? "badge-out-of-scope" : "badge-medium"}`}>
                  {st.status}
                </span>
                <span style={{ color: "var(--text-secondary)" }}>{st.detail}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Synthesized Cross-Source Attack Chains */}
      {intelligence && intelligence.attack_chains && intelligence.attack_chains.length > 0 && (
        <section className="card" style={{ marginBottom: "1.25rem", borderLeft: "4px solid var(--error)" }}>
          <div className="panel-heading" style={{ marginBottom: "0.75rem" }}>
            <div>
              <span className="section-kicker">CORRELATED RISK PATHS · POSTURE SCORE {intelligence.posture_score ?? 100}/100</span>
              <h3>Synthesized Attack Chains ({intelligence.attack_chains.length})</h3>
            </div>
            <button className="text-action" onClick={() => onNavigate("findings")}>Triage Findings <ArrowRight size={13}/></button>
          </div>
          <div style={{ display: "grid", gap: "0.65rem" }}>
            {intelligence.attack_chains.map((chain) => (
              <div key={chain.id} className="finding-preview" style={{ display: "grid", gap: "0.3rem" }}>
                <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: "0.5rem" }}>
                  <strong>{chain.title}</strong>
                  <div style={{ display: "flex", gap: "0.4rem" }}>
                    <span className={`badge badge-${chain.severity}`}>{chain.severity}</span>
                    <span className="badge badge-unrated">{chain.verification_priority}</span>
                  </div>
                </div>
                <ol style={{ margin: "0.2rem 0 0 1.2rem", fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                  {chain.steps.map((s, idx) => <li key={idx}>{s}</li>)}
                </ol>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Prioritized High-Value Targets from Smart Intelligence */}
      {intelligence && intelligence.prioritized_targets.length > 0 && (
        <section className="card" style={{ marginBottom: "1.25rem" }}>
          <div className="panel-heading" style={{ marginBottom: "0.75rem" }}>
            <div>
              <span className="section-kicker">SMART PRIORITIZATION</span>
              <h3>High-Value Targets to Test First ({intelligence.prioritized_targets.length})</h3>
            </div>
            <button className="text-action" onClick={() => onNavigate("planner")}>Open Replay Lab <ArrowRight size={13}/></button>
          </div>
          <div style={{ display: "grid", gap: "0.55rem" }}>
            {intelligence.prioritized_targets.slice(0, 6).map((item) => (
              <div key={item.asset_id} className="finding-preview" style={{ display: "grid", gap: "0.25rem" }}>
                <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: "0.5rem" }}>
                  <strong style={{ fontFamily: "var(--font-mono)", fontSize: "0.82rem", wordBreak: "break-all" }}>{item.value}</strong>
                  <span className={`badge ${item.priority_score >= 50 ? "badge-high" : "badge-medium"}`}>Score {item.priority_score}</span>
                </div>
                <div style={{ fontSize: "0.76rem", color: "var(--text-secondary)" }}>
                  Signals: {item.reasons.join(" · ")}
                </div>
                <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                  Next step: {item.recommended_actions[0] || "Review manually"}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className="overview-lower-grid">
        <section className="card workflow-card">
          <div className="panel-heading"><div><span className="section-kicker">EVIDENCE-LED WORKFLOW</span><h3>From scope to report</h3></div><LockKeyhole size={17}/></div>
          <div className="workflow-steps">
            <button className="workflow-step" onClick={() => onNavigate("programs")}><span className="workflow-icon"><Shield size={16}/></span><span><b>01 · Define scope</b><small>Record program boundaries and exclusions.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("assets")}><span className="workflow-icon"><Radar size={16}/></span><span><b>02 · Map assets &amp; graph</b><small>Review discovered assets and Surface Graph.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("planner")}><span className="workflow-icon"><Bug size={16}/></span><span><b>03 · Plan &amp; Replay Lab</b><small>Run scoped Auth Matrix checks and save evidence.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("reports")}><span className="workflow-icon"><FileCheck2 size={16}/></span><span><b>04 · Report findings</b><small>Export only recorded workspace data.</small></span><ArrowRight size={14}/></button>
          </div>
          <div className="scope-footnote">Active scanner capabilities vary by adapter and OS-level egress policy. NEXTRACE does not promise automatic vulnerability discovery.</div>
        </section>
        <section className="card recent-findings-card">
          <div className="panel-heading"><div><span className="section-kicker">REVIEW QUEUE</span><h3>Recent findings</h3></div><button className="text-action" onClick={() => onNavigate("findings")}>View all <ArrowRight size={13}/></button></div>
          {findings.length === 0 ? <div className="empty-findings"><Bug size={23}/><strong>No findings recorded</strong><span>Findings appear here after they are documented in this workspace.</span></div> : <div className="recent-finding-list">{findings.slice(0, 4).map((finding) => <button className="recent-finding" key={finding.id} onClick={() => onNavigate("findings")}><span className="finding-title">{finding.title}</span><span className={`badge badge-${finding.severity}`}>{finding.severity}</span><small>{finding.status.replace(/_/g, " ")}</small></button>)}</div>}
        </section>
      </div>
    </div>
  );
};
