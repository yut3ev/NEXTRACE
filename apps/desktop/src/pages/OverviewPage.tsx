import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bug,
  CheckCircle2,
  Globe,
  Layers,
  Play,
  Shield,
  ShieldAlert,
  Terminal,
  Zap,
} from "lucide-react";
import {
  Asset,
  Finding,
  Job,
  JobLiveEvent,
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

export const OverviewPage: React.FC<OverviewPageProps> = ({
  program,
  assets,
  findings,
  jobs,
  onNavigate,
  onRefreshData,
}) => {
  const [targetDomain, setTargetDomain] = useState("");
  const [scanMode, setScanMode] = useState<"passive" | "active">("active");
  const [activeApproved, setActiveApproved] = useState(true);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [useLiveOsv, setUseLiveOsv] = useState(true);
  const [pipelineBusy, setPipelineBusy] = useState(false);
  const [pipelineError, setPipelineError] = useState("");
  const [pipelineResult, setPipelineResult] = useState<SmartPipelineRunResult | null>(null);
  const [liveFeed, setLiveFeed] = useState<Array<{ time: string; level: string; type: string; msg: string }>>([]);
  const [intelligence, setIntelligence] = useState<PipelineIntelligenceSummary | null>(null);

  const inScopeCount = assets.filter((asset) => asset.scope_status === "in_scope").length;
  const highCritFindings = findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const runningJobs = jobs.filter((job) => job.status === "running" || job.status === "validating_scope").length;
  const postureScore = intelligence?.posture_score ?? 100;
  const postureColor = postureScore >= 80 ? "var(--success)" : postureScore >= 50 ? "var(--warning)" : "var(--error)";

  useEffect(() => {
    setPipelineResult(null);
    setPipelineError("");
    setLiveFeed([]);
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
        const firstRule = rules.find((r) => r.rule_type === "include");
        if (firstRule) {
          setTargetDomain(firstRule.pattern.replace(/^\*\./, "").trim());
        }
      })
      .catch(() => undefined);
  }, [program?.id, assets.length, findings.length]);

  useEffect(() => {
    let unsub: (() => void) | undefined;
    ipc
      .subscribeToJobEvents((ev: JobLiveEvent) => {
        const eventType = String((ev as any).event_type || "");
        const msg = String((ev as any).message_safe || "");
        const level = String((ev as any).level || "info");
        if (eventType.startsWith("STAGE_") || eventType.startsWith("PIPELINE_") || eventType.startsWith("BUILTIN_")) {
          const stamp = new Date().toLocaleTimeString([], { hour12: false });
          setLiveFeed((prev) => [...prev.slice(-24), { time: stamp, level, type: eventType, msg }]);
        }
        if (eventType === "PIPELINE_FINISHED") {
          const details = (ev as any).details_redacted_json as SmartPipelineRunResult | undefined;
          if (details?.stages) {
            setPipelineResult(details);
            if (details.intelligence) setIntelligence(details.intelligence);
          }
          setPipelineBusy(false);
          onRefreshData?.();
        } else if (eventType === "PIPELINE_FAILED") {
          setPipelineError(msg || "Smart Assessment Pipeline failed.");
          setPipelineBusy(false);
        }
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => undefined);
    return () => {
      unsub?.();
    };
  }, [onRefreshData]);

  const handleLaunchPipeline = async () => {
    if (!program?.id || !targetDomain.trim() || pipelineBusy) return;
    setPipelineBusy(true);
    setPipelineError("");
    setPipelineResult(null);
    setLiveFeed([{ time: new Date().toLocaleTimeString([], { hour12: false }), level: "info", type: "STARTING", msg: `Launching assessment for ${targetDomain.trim()}…` }]);

    const payload = {
      program_id: program.id,
      target: targetDomain.trim(),
      include_active: scanMode === "active",
      active_approved: scanMode === "active" && activeApproved,
      allow_private_networks: allowPrivate,
      use_live_osv: useLiveOsv,
      run_subfinder: true,
    };

    try {
      if (ipc.isEngineConnectedMode()) {
        await ipc.sendCommand("pipeline.run_async", payload);
      } else {
        const res = await ipc.sendCommand<SmartPipelineRunResult>("pipeline.run", payload);
        setPipelineResult(res);
        setIntelligence(res.intelligence);
        setPipelineBusy(false);
        onRefreshData?.();
      }
    } catch (err) {
      setPipelineError(err instanceof Error ? err.message : "Failed to launch assessment pipeline.");
      setPipelineBusy(false);
    }
  };

  const recentFindings = findings.slice(0, 10);

  return (
    <div className="page-body" style={{ display: "grid", gap: "1.25rem" }}>
      {/* Clean Workspace Header Bar */}
      <header
        className="card"
        style={{
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "1rem",
          padding: "1.1rem 1.35rem",
          borderLeft: "4px solid var(--accent)",
        }}
      >
        <div>
          <div style={{ fontSize: "0.72rem", letterSpacing: "0.08em", color: "var(--text-muted)", fontWeight: 600 }}>
            NEXTRACE v2 · UNIFIED SECURITY WORKSPACE
          </div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700, margin: "0.15rem 0 0.2rem" }}>
            {program ? program.name : "No Active Workspace Selected"}
          </h1>
          <div style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
            Scope-locked reconnaissance, live posture auditing, and evidence-backed findings in one view.
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.85rem", flexWrap: "wrap" }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.55rem",
              padding: "0.45rem 0.85rem",
              borderRadius: "var(--radius-md)",
              background: "var(--bg-primary)",
              border: "1px solid var(--border)",
            }}
          >
            <Shield size={18} color={postureColor} />
            <div>
              <div style={{ fontSize: "0.68rem", color: "var(--text-muted)", lineHeight: 1.1 }}>POSTURE SCORE</div>
              <div style={{ fontSize: "1.05rem", fontWeight: 700, color: postureColor }}>{postureScore} / 100</div>
            </div>
          </div>
          <button className="btn btn-secondary" onClick={() => onNavigate("programs")}>
            Configure Scope <ArrowRight size={14} />
          </button>
        </div>
      </header>

      {/* 4 Interactive KPI Tiles */}
      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: "0.9rem" }}>
        <button
          type="button"
          className="card"
          onClick={() => onNavigate("assets")}
          style={{ textAlign: "left", cursor: "pointer", padding: "1rem 1.15rem" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.78rem" }}>
            <span>Attack Surface</span>
            <Globe size={16} color="var(--accent)" />
          </div>
          <div style={{ fontSize: "1.65rem", fontWeight: 700, margin: "0.25rem 0 0.1rem" }}>{assets.length}</div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>{inScopeCount} in-scope assets</div>
        </button>

        <button
          type="button"
          className="card"
          onClick={() => onNavigate("findings")}
          style={{ textAlign: "left", cursor: "pointer", padding: "1rem 1.15rem" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.78rem" }}>
            <span>Findings</span>
            <Bug size={16} color={highCritFindings > 0 ? "var(--error)" : "var(--accent)"} />
          </div>
          <div style={{ fontSize: "1.65rem", fontWeight: 700, margin: "0.25rem 0 0.1rem" }}>{findings.length}</div>
          <div style={{ fontSize: "0.75rem", color: highCritFindings > 0 ? "var(--error)" : "var(--text-muted)" }}>
            {highCritFindings} critical / high
          </div>
        </button>

        <button
          type="button"
          className="card"
          onClick={() => onNavigate("assets")}
          style={{ textAlign: "left", cursor: "pointer", padding: "1rem 1.15rem" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.78rem" }}>
            <span>CVE / KEV Intel</span>
            <ShieldAlert size={16} color={(intelligence?.counts.cisa_kev_alerts ?? 0) > 0 ? "var(--error)" : "var(--warning)"} />
          </div>
          <div style={{ fontSize: "1.65rem", fontWeight: 700, margin: "0.25rem 0 0.1rem" }}>
            {intelligence?.counts.cve_hypotheses ?? 0}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
            {intelligence?.counts.cisa_kev_alerts ?? 0} CISA KEV alerts
          </div>
        </button>

        <button
          type="button"
          className="card"
          onClick={() => onNavigate("jobs")}
          style={{ textAlign: "left", cursor: "pointer", padding: "1rem 1.15rem" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.78rem" }}>
            <span>Attack Chains &amp; Jobs</span>
            <Activity size={16} color="var(--accent)" />
          </div>
          <div style={{ fontSize: "1.65rem", fontWeight: 700, margin: "0.25rem 0 0.1rem" }}>
            {intelligence?.attack_chains?.length ?? 0}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
            {jobs.length} jobs ({runningJobs} running)
          </div>
        </button>
      </section>

      {/* Unified Assessment Launchpad + Live SSE Progress Feed */}
      <section className="card" style={{ padding: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", marginBottom: "0.85rem" }}>
          <div>
            <div style={{ fontSize: "0.72rem", letterSpacing: "0.07em", color: "var(--accent)", fontWeight: 600 }}>
              UNIFIED 5-STAGE ASSESSMENT ENGINE (BUILT-IN PYTHON · NO EXTERNAL BINARIES REQUIRED)
            </div>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.45rem", marginTop: "0.15rem" }}>
              <Zap size={17} color="var(--accent)" /> Run Full Scoped Assessment
            </h2>
          </div>

          <div style={{ display: "inline-flex", background: "var(--bg-primary)", borderRadius: "var(--radius-sm)", padding: "0.2rem", border: "1px solid var(--border)" }}>
            <button
              type="button"
              className={`btn ${scanMode === "active" ? "btn-primary" : "btn-secondary"}`}
              style={{ padding: "0.35rem 0.7rem", fontSize: "0.76rem", border: "none" }}
              onClick={() => setScanMode("active")}
              disabled={pipelineBusy}
            >
              Full Authorized Audit
            </button>
            <button
              type="button"
              className={`btn ${scanMode === "passive" ? "btn-primary" : "btn-secondary"}`}
              style={{ padding: "0.35rem 0.7rem", fontSize: "0.76rem", border: "none" }}
              onClick={() => setScanMode("passive")}
              disabled={pipelineBusy}
            >
              Passive OSINT Only
            </button>
          </div>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.65rem", alignItems: "center" }}>
          <input
            type="text"
            className="form-input"
            placeholder={program ? "Target domain or URL (e.g. app.example.com or http://127.0.0.1:3000)" : "Select or create a program first"}
            value={targetDomain}
            onChange={(e) => setTargetDomain(e.target.value)}
            disabled={!program || pipelineBusy}
            style={{ flex: "1 1 280px", fontFamily: "var(--font-mono)", fontSize: "0.85rem" }}
          />
          <button
            className="btn btn-primary"
            onClick={() => void handleLaunchPipeline()}
            disabled={!program || !targetDomain.trim() || pipelineBusy || (scanMode === "active" && !activeApproved)}
            style={{ padding: "0.55rem 1.15rem", fontWeight: 600 }}
          >
            <Play size={15} /> {pipelineBusy ? "Scanning Live…" : "Start Assessment"}
          </button>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: "1rem", marginTop: "0.7rem", fontSize: "0.78rem", color: "var(--text-secondary)" }}>
          {scanMode === "active" && (
            <>
              <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", color: "var(--warning)", cursor: "pointer" }}>
                <input type="checkbox" checked={activeApproved} onChange={(e) => setActiveApproved(e.target.checked)} disabled={pipelineBusy} />
                Explicit authorization confirmed for live HTTP posture &amp; exposure audit
              </label>
              <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", cursor: "pointer" }}>
                <input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} disabled={pipelineBusy} />
                Allow Local Lab / Private IPs (127.0.0.1 / RFC1918)
              </label>
            </>
          )}
          <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", cursor: "pointer" }}>
            <input type="checkbox" checked={useLiveOsv} onChange={(e) => setUseLiveOsv(e.target.checked)} disabled={pipelineBusy} />
            Correlate Live OSV.dev &amp; CISA KEV
          </label>
        </div>

        {pipelineError && (
          <div className="notice notice-error" role="alert" style={{ marginTop: "0.85rem" }}>
            <strong>Error:</strong> {pipelineError}
          </div>
        )}

        {/* Real-Time Streaming Stage Feed */}
        {liveFeed.length > 0 && (
          <div
            style={{
              marginTop: "0.9rem",
              background: "var(--bg-primary)",
              border: "1px solid var(--border)",
              borderRadius: "var(--radius-sm)",
              padding: "0.75rem 0.9rem",
              fontFamily: "var(--font-mono)",
              fontSize: "0.75rem",
              maxHeight: "170px",
              overflowY: "auto",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", color: "var(--text-muted)", marginBottom: "0.4rem", fontWeight: 600 }}>
              <Terminal size={13} /> LIVE ENGINE STREAM {pipelineBusy ? "· RUNNING" : "· COMPLETE"}
            </div>
            {liveFeed.map((item, idx) => (
              <div
                key={idx}
                style={{
                  color: item.level === "error" ? "var(--error)" : item.level === "warning" ? "var(--warning)" : "var(--text-secondary)",
                  lineHeight: 1.5,
                }}
              >
                <span style={{ color: "var(--text-muted)" }}>[{item.time}]</span>{" "}
                <strong style={{ color: "var(--text-primary)" }}>{item.type}</strong> — {item.msg}
              </div>
            ))}
          </div>
        )}

        {/* Completed 5-Stage Summary Pills */}
        {pipelineResult && (
          <div style={{ marginTop: "0.85rem", display: "grid", gap: "0.45rem" }}>
            {pipelineResult.stages.map((st) => (
              <div
                key={st.stage}
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  gap: "0.5rem",
                  padding: "0.5rem 0.75rem",
                  background: "var(--bg-primary)",
                  borderRadius: "var(--radius-sm)",
                  border: "1px solid var(--border)",
                  fontSize: "0.79rem",
                }}
              >
                {st.status === "completed" ? <CheckCircle2 size={14} color="var(--success)" /> : <AlertTriangle size={14} color="var(--warning)" />}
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

      {/* Unified Results Panel: Findings + Attack Chains & Priorities */}
      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: "1rem" }}>
        {/* Left: Latest Candidate Findings */}
        <div className="card" style={{ padding: "1.15rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
            <h3 style={{ fontSize: "0.98rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.45rem" }}>
              <Bug size={16} color="var(--error)" /> Latest Findings ({findings.length})
            </h3>
            <button className="btn btn-secondary" style={{ fontSize: "0.74rem", padding: "0.3rem 0.65rem" }} onClick={() => onNavigate("findings")}>
              Open Triage <ArrowRight size={13} />
            </button>
          </div>
          {recentFindings.length === 0 ? (
            <div style={{ fontSize: "0.82rem", color: "var(--text-muted)", padding: "1.2rem 0" }}>
              No candidate findings recorded yet. Launch an assessment above or import HAR/OpenAPI/SAST files in Traffic &amp; APIs.
            </div>
          ) : (
            <div style={{ display: "grid", gap: "0.45rem" }}>
              {recentFindings.map((f) => (
                <div
                  key={f.id}
                  onClick={() => onNavigate("findings")}
                  style={{
                    cursor: "pointer",
                    padding: "0.55rem 0.7rem",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--bg-primary)",
                    border: "1px solid var(--border)",
                    borderLeft: `3px solid ${f.severity === "critical" || f.severity === "high" ? "var(--error)" : f.severity === "medium" ? "var(--warning)" : "var(--accent)"}`,
                    fontSize: "0.8rem",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", marginBottom: "0.15rem" }}>
                    <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                    <span style={{ fontSize: "0.72rem", color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>{f.category}</span>
                  </div>
                  <div style={{ fontWeight: 600 }}>{f.title}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right: Attack Chains & Prioritized Targets */}
        <div style={{ display: "grid", gap: "1rem", alignContent: "start" }}>
          <div className="card" style={{ padding: "1.15rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.7rem" }}>
              <h3 style={{ fontSize: "0.98rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.45rem" }}>
                <Layers size={16} color="var(--warning)" /> Synthesized Attack Chains ({intelligence?.attack_chains?.length ?? 0})
              </h3>
              <button className="btn btn-secondary" style={{ fontSize: "0.74rem", padding: "0.3rem 0.65rem" }} onClick={() => onNavigate("reports")}>
                Export Report <ArrowRight size={13} />
              </button>
            </div>
            {!intelligence?.attack_chains?.length ? (
              <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                Multi-step chains appear automatically when correlated weaknesses (e.g. CORS + Session, BOLA + Schema, CISA KEV, Cache + Internal) are recorded.
              </div>
            ) : (
              <div style={{ display: "grid", gap: "0.55rem" }}>
                {intelligence.attack_chains.map((ch) => (
                  <div
                    key={ch.id}
                    style={{
                      padding: "0.65rem 0.8rem",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--bg-primary)",
                      border: "1px solid var(--border)",
                      borderLeft: `3px solid ${ch.severity === "critical" ? "var(--error)" : "var(--warning)"}`,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", marginBottom: "0.25rem" }}>
                      <span className={`badge badge-${ch.severity}`}>{ch.severity}</span>
                      <span className="badge badge-unrated">{ch.verification_priority}</span>
                      <strong style={{ fontSize: "0.83rem" }}>{ch.title}</strong>
                    </div>
                    <ul style={{ margin: 0, paddingLeft: "1.1rem", fontSize: "0.76rem", color: "var(--text-secondary)" }}>
                      {ch.steps.map((s, idx) => (
                        <li key={idx}>{s}</li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}
          </div>

          {intelligence && intelligence.prioritized_targets.length > 0 && (
            <div className="card" style={{ padding: "1.15rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.65rem" }}>
                <h3 style={{ fontSize: "0.95rem", fontWeight: 700 }}>High-Value Priority Targets</h3>
                <button className="btn btn-secondary" style={{ fontSize: "0.74rem", padding: "0.3rem 0.65rem" }} onClick={() => onNavigate("planner")}>
                  Open Replay Lab <ArrowRight size={13} />
                </button>
              </div>
              <div style={{ display: "grid", gap: "0.4rem" }}>
                {intelligence.prioritized_targets.slice(0, 6).map((t) => (
                  <div
                    key={t.asset_id}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: "0.5rem",
                      padding: "0.45rem 0.65rem",
                      background: "var(--bg-primary)",
                      borderRadius: "var(--radius-sm)",
                      border: "1px solid var(--border)",
                      fontSize: "0.78rem",
                    }}
                  >
                    <span style={{ fontFamily: "var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{t.value}</span>
                    <span className={`badge ${t.priority_score >= 60 ? "badge-high" : "badge-medium"}`}>{t.priority_score}/100</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
