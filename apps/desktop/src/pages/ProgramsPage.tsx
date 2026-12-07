import React, { useState, useEffect, useRef } from "react";
import { Plus, Trash2, CheckCircle2, XCircle } from "lucide-react";
import { Program, ScopeRule, ScopeDecision, ipc } from "../services/ipc";

interface ProgramsPageProps {
  programs: Program[];
  activeProgramId: string;
  onRefreshPrograms: () => void;
}

export const ProgramsPage: React.FC<ProgramsPageProps> = ({
  programs,
  activeProgramId,
  onRefreshPrograms,
}) => {
  const [rules, setRules] = useState<ScopeRule[]>([]);
  const [newProgramName, setNewProgramName] = useState("");
  const [newPolicyUrl, setNewPolicyUrl] = useState("");
  const [showNewProgramModal, setShowNewProgramModal] = useState(false);

  // New Rule Form
  const [newPattern, setNewPattern] = useState("");
  const [newRuleType, setNewRuleType] = useState<"include" | "exclude">("include");
  const [newMatcherType, setNewMatcherType] = useState<"domain" | "url_prefix" | "ip" | "cidr">("domain");
  const [newScheme, setNewScheme] = useState<string>("");
  const [newPort, setNewPort] = useState<string>("");
  const [isWildcard, setIsWildcard] = useState(false);
  const [actionError, setActionError] = useState("");

  // Live Scope Checker
  const [testTarget, setTestTarget] = useState("");
  const [testDecision, setTestDecision] = useState<ScopeDecision | null>(null);
  const [testDecisionProgramId, setTestDecisionProgramId] = useState("");
  const [rulesProgramId, setRulesProgramId] = useState("");
  const rulesRequest = useRef(0);
  const scopeCheckRequest = useRef(0);

  useEffect(() => {
    rulesRequest.current += 1;
    scopeCheckRequest.current += 1;
    setRules([]);
    setRulesProgramId("");
    setTestDecision(null);
    setTestDecisionProgramId("");
    if (activeProgramId) {
      void loadRules(activeProgramId);
    }
    return () => {
      rulesRequest.current += 1;
      scopeCheckRequest.current += 1;
    };
  }, [activeProgramId]);

  const loadRules = async (pid: string) => {
    const requestId = ++rulesRequest.current;
    try {
      const list = await ipc.sendCommand<ScopeRule[]>("scope.list", { program_id: pid });
      if (requestId !== rulesRequest.current) return;
      setRules(list);
      setRulesProgramId(pid);
    } catch {
      if (requestId === rulesRequest.current) {
        setRules([]);
        setRulesProgramId(pid);
      }
    }
  };

  const handleCreateProgram = async () => {
    if (!newProgramName.trim()) return;
    setActionError("");
    try {
      await ipc.sendCommand("programs.create", {
        name: newProgramName.trim(),
        policy_url: newPolicyUrl.trim() || undefined,
      });
      setNewProgramName("");
      setNewPolicyUrl("");
      setShowNewProgramModal(false);
      onRefreshPrograms();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to create program.");
    }
  };

  const handleAddRule = async () => {
    if (!newPattern.trim() || !activeProgramId) return;
    setActionError("");
    scopeCheckRequest.current += 1;
    setTestDecision(null);
    setTestDecisionProgramId("");
    try {
      await ipc.sendCommand("scope.create_rule", {
        program_id: activeProgramId,
        rule_type: newRuleType,
        matcher_type: newMatcherType,
        pattern: newPattern.trim(),
        scheme: newScheme || undefined,
        port: newPort.trim() ? Number(newPort.trim()) : undefined,
        wildcard: newMatcherType === "domain" ? isWildcard : false,
      });
      setNewPattern("");
      setNewPort("");
      loadRules(activeProgramId);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to add scope rule.");
    }
  };

  const handleTestScope = async () => {
    if (!testTarget.trim() || !activeProgramId) return;
    setActionError("");
    const programId = activeProgramId;
    const requestId = ++scopeCheckRequest.current;
    try {
      const dec = await ipc.sendCommand<ScopeDecision>("scope.evaluate", {
        program_id: programId,
        target: testTarget.trim(),
      });
      if (requestId !== scopeCheckRequest.current) return;
      setTestDecision(dec);
      setTestDecisionProgramId(programId);
    } catch (err) {
      if (requestId === scopeCheckRequest.current) {
        setActionError(err instanceof Error ? err.message : "Scope evaluation failed.");
      }
    }
  };

  const activeProgram = programs.find((p) => p.id === activeProgramId);
  const visibleRules = rulesProgramId === activeProgramId ? rules : [];

  return (
    <div className="page-body">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>
            Program &amp; Scope Management {activeProgram ? `— ${activeProgram.name}` : ""}
          </h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Define authorized target boundaries, explicit exclusions, and verified wildcards.
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowNewProgramModal(true)}>
          <Plus size={16} /> New Program
        </button>
      </div>

      {actionError && <div className="notice notice-error" role="alert" style={{ marginBottom: "1rem" }}>{actionError}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "1.5fr 1fr", gap: "1.5rem" }}>
        {/* Scope Rules List */}
        <div>
          <div className="card">
            <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: "1rem" }}>
              Active Scope Rules ({visibleRules.length})
            </h3>

            {/* Add Rule Inline Form */}
            <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", marginBottom: "1rem", alignItems: "center" }}>
              <select
                className="form-input"
                style={{ width: "105px" }}
                value={newRuleType}
                aria-label="Rule type"
                onChange={(e) => setNewRuleType(e.target.value as "include" | "exclude")}
              >
                <option value="include">Include</option>
                <option value="exclude">Exclude</option>
              </select>

              <select
                className="form-input"
                style={{ width: "120px" }}
                value={newMatcherType}
                aria-label="Matcher type"
                onChange={(e) => setNewMatcherType(e.target.value as "domain" | "url_prefix" | "ip" | "cidr")}
              >
                <option value="domain">Domain</option>
                <option value="url_prefix">URL Prefix</option>
                <option value="ip">IP</option>
                <option value="cidr">CIDR</option>
              </select>

              <input
                type="text"
                className="form-input"
                placeholder={
                  newMatcherType === "domain"
                    ? "domain.com or *.domain.com"
                    : newMatcherType === "url_prefix"
                    ? "https://api.domain.com/v1"
                    : newMatcherType === "ip"
                    ? "203.0.113.10"
                    : "203.0.113.0/24"
                }
                value={newPattern}
                onChange={(e) => setNewPattern(e.target.value)}
                style={{ flex: "1 1 180px", minWidth: "160px" }}
              />

              <select
                className="form-input"
                style={{ width: "92px" }}
                value={newScheme}
                aria-label="Scheme constraint"
                onChange={(e) => setNewScheme(e.target.value)}
              >
                <option value="">Any</option>
                <option value="https">https</option>
                <option value="http">http</option>
              </select>

              <input
                type="number"
                min={1}
                max={65535}
                className="form-input"
                placeholder="Port"
                aria-label="Optional port"
                value={newPort}
                onChange={(e) => setNewPort(e.target.value)}
                style={{ width: "80px" }}
              />

              {newMatcherType === "domain" && (
                <label style={{ display: "flex", alignItems: "center", gap: "0.3rem", fontSize: "0.8rem", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={isWildcard}
                    onChange={(e) => setIsWildcard(e.target.checked)}
                  />
                  Wildcard
                </label>
              )}

              <button className="btn btn-primary" onClick={handleAddRule} disabled={!activeProgramId || !newPattern.trim()}>
                Add Rule
              </button>
            </div>

            {/* Table */}
            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Matcher</th>
                    <th>Pattern</th>
                    <th>Bounds</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRules.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: "center", color: "var(--text-muted)", padding: "1.5rem" }}>
                        No scope rules configured yet. Add inclusion rules above.
                      </td>
                    </tr>
                  ) : (
                    visibleRules.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <span className={`badge ${r.rule_type === "include" ? "badge-in-scope" : "badge-out-of-scope"}`}>
                            {r.rule_type}
                          </span>
                        </td>
                        <td><span className="badge badge-unrated">{r.matcher_type}</span></td>
                        <td style={{ fontFamily: "var(--font-mono)" }}>{r.pattern}</td>
                        <td style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                          {[
                            r.matcher_type === "domain" ? (r.wildcard ? "*.wildcard" : "exact") : null,
                            r.scheme ? r.scheme : null,
                            r.port ? `:${r.port}` : null,
                          ].filter(Boolean).join(" · ") || "—"}
                        </td>
                        <td>
                          <button
                            onClick={async () => {
                              scopeCheckRequest.current += 1;
                              setTestDecision(null);
                              setTestDecisionProgramId("");
                              await ipc.sendCommand("scope.delete_rule", { rule_id: r.id });
                              loadRules(activeProgramId);
                            }}
                            style={{ background: "none", border: "none", color: "var(--error)", cursor: "pointer" }}
                          >
                            <Trash2 size={14} />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Live Scope Checker Tool */}
        <div>
          <div className="card">
            <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: "0.75rem" }}>
              Live Boundary Guard Checker
            </h3>
            <p style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginBottom: "1rem" }}>
              Test any URL, hostname, or IP against the active ScopeGuard rules before scanning.
            </p>

            <div className="form-group">
              <input
                type="text"
                className="form-input"
                placeholder="https://staging.target.com/api"
                value={testTarget}
                onChange={(e) => {
                  scopeCheckRequest.current += 1;
                  setTestTarget(e.target.value);
                  setTestDecision(null);
                  setTestDecisionProgramId("");
                }}
              />
            </div>
            <button className="btn btn-secondary" style={{ width: "100%", justifyContent: "center" }} onClick={handleTestScope}>
              Check Scope Decision
            </button>

            {testDecision && testDecisionProgramId === activeProgramId && (
              <div
                style={{
                  marginTop: "1.25rem",
                  padding: "1rem",
                  borderRadius: "var(--radius-md)",
                  background: testDecision.is_in_scope ? "rgba(16, 185, 129, 0.1)" : "rgba(239, 68, 68, 0.1)",
                  border: `1px solid ${testDecision.is_in_scope ? "var(--success)" : "var(--error)"}`,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.5rem" }}>
                  {testDecision.is_in_scope ? (
                    <CheckCircle2 color="var(--success)" size={18} />
                  ) : (
                    <XCircle color="var(--error)" size={18} />
                  )}
                  <strong style={{ color: testDecision.is_in_scope ? "var(--success)" : "var(--error)" }}>
                    {testDecision.is_in_scope ? "AUTHORIZED IN SCOPE" : "OUT OF SCOPE / DENIED"}
                  </strong>
                </div>
                <div style={{ fontSize: "0.75rem", fontFamily: "var(--font-mono)", color: "var(--text-secondary)" }}>
                  <div>Canonical Host: {testDecision.canonical_host}</div>
                  {testDecision.denial_reason && (
                    <div style={{ marginTop: "4px", color: "var(--error)" }}>
                      Reason: {testDecision.denial_reason}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* New Program Modal */}
      {showNewProgramModal && (
        <div className="modal-overlay" onClick={() => setShowNewProgramModal(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ marginBottom: "1rem" }}>Create New Assessment Program</h3>
            <div className="form-group">
              <label className="form-label">Program Name</label>
              <input
                type="text"
                className="form-input"
                placeholder="e.g. Stripe Bug Bounty"
                value={newProgramName}
                onChange={(e) => setNewProgramName(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Official Policy URL</label>
              <input
                type="text"
                className="form-input"
                placeholder="https://hackerone.com/stripe"
                value={newPolicyUrl}
                onChange={(e) => setNewPolicyUrl(e.target.value)}
              />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem", marginTop: "1.5rem" }}>
              <button className="btn btn-secondary" onClick={() => setShowNewProgramModal(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={handleCreateProgram}>
                Create Program
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
