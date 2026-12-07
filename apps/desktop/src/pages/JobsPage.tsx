import React, { useEffect, useState } from "react";
import { XCircle } from "lucide-react";
import { Job, JobEvent, JobLiveEvent, Program, ToolStatus } from "../services/ipc";
import { ipc } from "../services/ipc";

interface JobsPageProps {
  program?: Program;
  jobs: Job[];
  onRefreshJobs: () => void;
}

export const JobsPage: React.FC<JobsPageProps> = ({ program, jobs, onRefreshJobs }) => {
  const [engineStatus, setEngineStatus] = useState<"checking" | "connected" | "unavailable" | "preview">("checking");
  const [selectedJob, setSelectedJob] = useState<Job | null>(null);
  const [jobEvents, setJobEvents] = useState<JobEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [preflightTargets, setPreflightTargets] = useState("");
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [preflightNotice, setPreflightNotice] = useState<string | null>(null);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [stage, setStage] = useState("asset_discovery");
  const [toolId, setToolId] = useState("builtin_osint");
  const [reconTargets, setReconTargets] = useState("");
  const [reconConfig, setReconConfig] = useState("{}");
  const [runBusy, setRunBusy] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runNotice, setRunNotice] = useState<string | null>(null);
  const [briefingIndex, setBriefingIndex] = useState(0);

  const briefingLines = [
    "Scope decisions happen in the engine before any adapter starts.",
    "Live events are persisted for review; the UI never invents findings.",
    "Candidate matches stay unverified until evidence and human review exist.",
    "Active network tools remain fail-closed until OS-level egress enforcement is verified.",
  ];

  const selectedJobId = selectedJob?.id;

  useEffect(() => {
    let active = true;
    const checkEngine = async () => {
      try {
        const result = await ipc.sendCommand<{ pong?: boolean; mode?: string }>("ping");
        if (!active) return;
        setEngineStatus(result.mode === "browser_preview" ? "preview" : result.pong === true ? "connected" : "unavailable");
      } catch {
        if (active) setEngineStatus("unavailable");
      }
    };
    void checkEngine();
    const timer = window.setInterval(() => void checkEngine(), 10_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!selectedJobId) return;
    const current = jobs.find((job) => job.id === selectedJobId);
    if (current) setSelectedJob(current);
  }, [jobs, selectedJobId]);

  const stageTools: Record<string, string[]> = {
    asset_discovery: ["builtin_osint", "subfinder", "dnsx"],
    endpoint_discovery: ["builtin_live_auditor", "httpx", "katana"],
    content_discovery: ["ffuf"],
    vulnerability_checks: ["builtin_live_auditor", "nuclei"],
  };

  useEffect(() => {
    ipc.sendCommand<ToolStatus[]>("tools.registry")
      .then((result) => setTools(Array.isArray(result) ? result : []))
      .catch(() => setTools([]));
  }, []);

  useEffect(() => {
    if (!stageTools[stage].includes(toolId)) setToolId(stageTools[stage][0]);
  }, [stage, toolId]);

  useEffect(() => {
    const timer = window.setInterval(() => setBriefingIndex((value) => (value + 1) % briefingLines.length), 4800);
    return () => window.clearInterval(timer);
  }, [briefingLines.length]);

  const handleReconRun = async () => {
    if (!program?.id || runBusy) return;
    const targets = reconTargets.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
    if (!targets.length) { setRunError("Enter at least one target, one per line."); return; }
    let config: Record<string, unknown>;
    try {
      const parsed = JSON.parse(reconConfig || "{}");
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Adapter configuration must be a JSON object.");
      config = parsed;
    } catch (error) { setRunError(error instanceof Error ? error.message : "Invalid adapter JSON."); return; }
    setRunBusy(true); setRunError(null); setRunNotice(null);
    try {
      const job = await ipc.sendCommand<Job>("jobs.run", { program_id: program.id, stage, tool_id: toolId, targets, config });
      setSelectedJob(job);
      setRunNotice(`Recon job ${job.status}: ${job.summary_json?.discovered_count ?? 0} observations, ${job.summary_json?.candidate_findings ?? 0} candidate findings. No finding is auto-verified.`);
      onRefreshJobs();
    } catch (error) { setRunError(error instanceof Error ? error.message : "Unable to run recon job."); }
    finally { setRunBusy(false); }
  };

  const handleScopePreflight = async () => {
    if (!program?.id || preflightBusy) return;
    const targets = preflightTargets.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
    if (targets.length === 0) {
      setPreflightError("Enter at least one target, one per line.");
      return;
    }
    setPreflightBusy(true);
    setPreflightError(null);
    setPreflightNotice(null);
    try {
      const job = await ipc.sendCommand<Job>("jobs.preflight", {
        program_id: program.id,
        targets,
      });
      setSelectedJob(job);
      setPreflightTargets("");
      setPreflightNotice(
        job.status === "completed"
          ? `Preflight completed: ${job.summary_json.in_scope_count} in-scope, ${job.summary_json.out_of_scope_count} denied. No network requests were made.`
          : "Preflight denied: no submitted targets matched the configured scope.",
      );
      onRefreshJobs();
    } catch (error) {
      setPreflightError(error instanceof Error ? error.message : "Unable to run scope preflight.");
    } finally {
      setPreflightBusy(false);
    }
  };


  useEffect(() => {
    if (!selectedJobId) {
      setJobEvents([]);
      setEventsError(null);
      setEventsLoading(false);
      return;
    }

    let cancelled = false;
    setJobEvents([]);
    setEventsError(null);
    setEventsLoading(true);

    ipc.sendCommand<JobEvent[]>("jobs.list_events", { job_id: selectedJobId })
      .then((events) => {
        if (!cancelled) setJobEvents(Array.isArray(events) ? events : []);
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setEventsError(error instanceof Error ? error.message : "Unable to load job events.");
        }
      })
      .finally(() => {
        if (!cancelled) setEventsLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedJobId]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    void ipc.subscribeToJobEvents((event: JobLiveEvent) => {
      if (!active || event.job_id !== selectedJobId) return;
      const liveEvent: JobEvent = {
        id: event.event_id,
        job_id: event.job_id || selectedJobId || "",
        level: event.payload.level || "info",
        event_type: event.event_type,
        message_safe: event.payload.message_safe || "",
        timestamp: event.timestamp,
        details_redacted_json: event.payload.details_redacted_json || {},
      };
      setJobEvents((previous) => previous.some((item) => item.id === liveEvent.id) ? previous : [...previous, liveEvent]);
      onRefreshJobs();
    }).then((cleanup) => { unlisten = cleanup; });
    return () => { active = false; unlisten?.(); };
  }, [selectedJobId, onRefreshJobs]);

  useEffect(() => {
    const hasActiveJobs = jobs.some((job) => job.status === "running" || job.status === "validating_scope" || job.status === "cancelling");
    if (!hasActiveJobs) return;
    const timer = window.setInterval(onRefreshJobs, 1000);
    return () => window.clearInterval(timer);
  }, [jobs, onRefreshJobs]);

  const handleCancel = async (job: Job) => {
    try {
      await ipc.sendCommand<Job>("jobs.cancel", { job_id: job.id });
      onRefreshJobs();
    } catch (error) {
      setRunError(error instanceof Error ? error.message : "Unable to cancel job.");
    }
  };

  const handleResume = async (job: Job) => {
    try {
      await ipc.sendCommand<Job>("jobs.resume", { job_id: job.id });
      onRefreshJobs();
    } catch (error) {
      setRunError(error instanceof Error ? error.message : "Unable to resume job.");
    }
  };

  return (
    <div className="page-body">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Reconnaissance & Jobs</h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Review persisted job history, execution summaries, and the event trail recorded by the engine.
          </p>
          <div className="workspace-briefing" aria-live="polite">
            <span className="workspace-briefing-dot" aria-hidden="true" />
            <span className="workspace-briefing-label">ENGINE BRIEF</span>
            <span key={briefingIndex} className="workspace-briefing-text">{briefingLines[briefingIndex]}</span>
          </div>
        </div>
        <span
          className={`badge ${engineStatus === "connected" ? "badge-in-scope" : engineStatus === "unavailable" ? "badge-out-of-scope" : "badge-medium"}`}
          aria-live="polite"
        >
          {engineStatus === "connected" ? "Engine connected" : engineStatus === "preview" ? "Browser preview — no engine" : engineStatus === "checking" ? "Checking engine…" : "Engine unavailable"}
        </span>
      </div>

      <div className="card" style={{ marginBottom: "1.25rem" }}>
        <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: "0.5rem" }}>Run Recon Stage</h3>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.8rem" }}>Each run is scope-checked in the engine. Active adapters stay blocked unless verified OS-level egress enforcement is available.</p>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: "0.75rem" }}>
          <label className="form-label">Stage<select className="form-input" value={stage} onChange={(event) => setStage(event.target.value)}>
            <option value="asset_discovery">Asset Discovery</option><option value="endpoint_discovery">Endpoint Discovery</option><option value="content_discovery">Content Discovery</option><option value="vulnerability_checks">Vulnerability Checks</option>
          </select></label>
          <label className="form-label">Adapter<select className="form-input" value={toolId} onChange={(event) => setToolId(event.target.value)}>
            {stageTools[stage].map((id) => (
              <option key={id} value={id}>
                {id === "builtin_osint"
                  ? "Built-in Passive OSINT Engine (Ready)"
                  : id === "builtin_live_auditor"
                    ? "Built-in Live Posture & Exposure Auditor (Ready)"
                    : `${id} (External Binary)`}
              </option>
            ))}
          </select></label>
        </div>
        <textarea className="form-input" rows={4} placeholder={"example.com\napi.example.com"} value={reconTargets} onChange={(event) => setReconTargets(event.target.value)} disabled={!program || runBusy} aria-label="Recon targets" style={{ width: "100%", resize: "vertical", margin: "0.75rem 0" }} />
        <label className="form-label">Adapter configuration (JSON)
          <textarea className="form-input" rows={3} value={reconConfig} onChange={(event) => setReconConfig(event.target.value)} disabled={runBusy} aria-label="Adapter configuration" />
        </label>
        {toolId === "builtin_osint" || toolId === "builtin_live_auditor" ? (
          <div className="notice notice-success" style={{ marginTop: "0.75rem" }}>
            Built-in Python Engine ready — no external binaries required. Runs asynchronously with live event streaming under ScopeGuard.
          </div>
        ) : (
          tools.length > 0 && (() => { const tool = tools.find((item) => item.id === toolId); return tool ? <div className="notice notice-warning" style={{ marginTop: "0.75rem" }}>{tool.active_execution_allowed ? "Adapter allowed by current policy." : tool.execution_blocked_reason || "Execution is fail-closed until egress enforcement is verified."}</div> : null; })()
        )}
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem", marginTop: "0.75rem" }}>
          <button className="btn btn-primary" onClick={handleReconRun} disabled={!program || runBusy || preflightBusy || !reconTargets.trim()}>{runBusy ? "Running…" : "Run Recon Job"}</button>
        </div>
        {runError && <div className="notice notice-warning" role="alert" style={{ marginTop: "0.75rem" }}>{runError}</div>}
        {runNotice && <div className="notice notice-info" role="status" style={{ marginTop: "0.75rem" }}>{runNotice}</div>}
      </div>

      <div className="card" style={{ marginBottom: "1.25rem" }}>
        <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: "0.5rem" }}>Scope Preflight (No Network Activity)</h3>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.8rem", marginBottom: "0.75rem" }}>
          Check targets against this program's saved scope rules. This creates a persisted job and event trail but never launches scanners or sends network requests.
        </p>
        <textarea
          className="form-input"
          rows={4}
          placeholder={"example.com\\napi.example.com\\nhttps://staging.example.com"}
          value={preflightTargets}
          onChange={(event) => setPreflightTargets(event.target.value)}
          disabled={!program || preflightBusy}
          aria-label="Targets for scope preflight"
          style={{ width: "100%", resize: "vertical", marginBottom: "0.75rem" }}
        />
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.75rem" }}>
          <button className="btn btn-primary" onClick={handleScopePreflight} disabled={!program || preflightBusy || !preflightTargets.trim()}>
            {preflightBusy ? "Checking scope…" : "Run Scope Preflight"}
          </button>
          {!program && <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Select a program first.</span>}
        </div>
        {preflightError && <div className="notice notice-warning" role="alert" style={{ marginTop: "0.75rem" }}>{preflightError}</div>}
        {preflightNotice && <div className="notice notice-info" role="status" style={{ marginTop: "0.75rem" }}>{preflightNotice}</div>}
      </div>
      <div className="notice notice-warning">Scanner matches are stored as candidate findings and require independent evidence plus human review before verification.</div>

      <div style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Task Type</th>
                <th>Status</th>
                <th>Discovered</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-muted)" }}>
                    No jobs are recorded yet. Run a Scope Preflight or configure an allowed Recon Stage above.
                  </td>
                </tr>
              ) : (
                jobs.map((job) => {
                  const isRunning = job.status === "running" || job.status === "validating_scope";
                  return (
                    <tr
                      key={job.id}
                      onClick={() => setSelectedJob(job)}
                      style={{ cursor: "pointer", background: selectedJob?.id === job.id ? "var(--bg-surface)" : undefined }}
                    >
                      <td style={{ fontFamily: "var(--font-mono)", fontWeight: 600 }}>{job.job_type}</td>
                      <td>
                        <span
                          className={`badge ${
                            job.status === "completed"
                              ? "badge-in-scope"
                              : isRunning
                              ? "badge-low"
                              : "badge-high"
                          }`}
                        >
                          {job.status}
                        </span>
                      </td>
                      <td>{job.summary_json?.discovered_count ?? 0} assets</td>
                      <td style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>
                        {new Date(job.created_at).toLocaleTimeString()}
                      </td>
                      <td>
                        {isRunning && (
                          <button
                            className="btn btn-danger"
                            onClick={(event) => { event.stopPropagation(); void handleCancel(job); }}
                            disabled={job.status === "cancelling"}
                            title="Cancel this running job"
                            style={{ padding: "2px 6px", fontSize: "0.75rem" }}
                          >
                            <XCircle size={12} /> Cancel
                          </button>
                        )}
                        {(job.status === "queued" || job.status === "interrupted") && (
                          <button
                            className="btn btn-secondary"
                            onClick={(event) => { event.stopPropagation(); void handleResume(job); }}
                            style={{ padding: "2px 6px", fontSize: "0.75rem" }}
                          >
                            Resume
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {selectedJob && (
          <div className="card job-live-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
              <h3 style={{ fontSize: "1rem", fontWeight: 600 }}>Task Execution Details</h3>
              <button
                onClick={() => setSelectedJob(null)}
                aria-label="Close job details"
                style={{ background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 260px), 1fr))", gap: "1rem" }}>
              <div>
                <label className="form-label">Task ID</label>
                <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem", overflowWrap: "anywhere" }}>{selectedJob.id}</div>
              </div>
              <div>
                <label className="form-label">Summary Metrics</label>
                <pre style={{ background: "var(--bg-primary)", padding: "0.5rem", borderRadius: "4px", fontSize: "0.75rem", overflowX: "auto" }}>
                  {JSON.stringify(selectedJob.summary_json, null, 2)}
                </pre>
              </div>
            </div>

            <div style={{ marginTop: "1.25rem" }}>
              <h4 style={{ fontSize: "0.9rem", fontWeight: 600, marginBottom: "0.75rem" }}>
                Execution Timeline ({jobEvents.length})
              </h4>
              {eventsLoading && (
                <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Loading recorded events…</p>
              )}
              {eventsError && (
                <div className="notice notice-warning" role="alert">
                  Could not load the job event history: {eventsError}
                </div>
              )}
              {!eventsLoading && !eventsError && jobEvents.length === 0 && (
                <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>No execution events are recorded for this job.</p>
              )}
              {!eventsLoading && !eventsError && jobEvents.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
                  {jobEvents.map((event) => (
                    <div
                      key={event.id}
                      style={{
                        borderLeft: `3px solid ${
                          event.level === "error"
                            ? "var(--error)"
                            : event.level === "warning"
                            ? "var(--warning)"
                            : "var(--border-strong)"
                        }`,
                        padding: "0.25rem 0 0.25rem 0.75rem",
                        minWidth: 0,
                      }}
                    >
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.5rem" }}>
                        <span className={`badge ${
                          event.level === "error"
                            ? "badge-high"
                            : event.level === "warning"
                            ? "badge-low"
                            : "badge-unrated"
                        }`}>{event.level}</span>
                        <strong style={{ fontSize: "0.8rem" }}>{event.event_type.replace(/_/g, " ")}</strong>
                        <span style={{ color: "var(--text-muted)", fontSize: "0.7rem" }}>
                          {new Date(event.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <p style={{ fontSize: "0.8rem", marginTop: "0.35rem", overflowWrap: "anywhere" }}>{event.message_safe}</p>
                      {event.details_redacted_json && Object.keys(event.details_redacted_json).length > 0 && (
                        <details style={{ marginTop: "0.4rem", fontSize: "0.75rem" }}>
                          <summary style={{ cursor: "pointer", color: "var(--text-secondary)" }}>View redacted event details</summary>
                          <pre style={{ background: "var(--bg-primary)", padding: "0.5rem", borderRadius: "4px", marginTop: "0.4rem", overflowX: "auto" }}>
                            {JSON.stringify(event.details_redacted_json, null, 2)}
                          </pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
