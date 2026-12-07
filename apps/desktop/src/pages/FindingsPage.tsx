import React, { useEffect, useState } from "react";
import { FilePlus2, Link2, Plus, ShieldAlert } from "lucide-react";
import { DuplicateSuggestion, EvidenceDetail, EvidenceSummary, Finding, Program, ipc } from "../services/ipc";

interface FindingsPageProps {
  program?: Program;
  findings: Finding[];
  searchQuery?: string;
  onRefreshFindings: () => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  program,
  findings,
  searchQuery = "",
  onRefreshFindings,
}) => {
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [reviewNote, setReviewNote] = useState("");
  const [reviewAction, setReviewAction] = useState<string>("verified");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Program evidence + duplicates
  const [programEvidence, setProgramEvidence] = useState<EvidenceSummary[]>([]);
  const [duplicates, setDuplicates] = useState<DuplicateSuggestion[]>([]);
  const [inspectedEvidence, setInspectedEvidence] = useState<EvidenceDetail | null>(null);

  // Create finding modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newCategory, setNewCategory] = useState("BOLA");
  const [newSeverity, setNewSeverity] = useState<Finding["severity"]>("medium");
  const [newConfidence, setNewConfidence] = useState<Finding["confidence"]>("medium");
  const [newImpact, setNewImpact] = useState("");
  const [newActual, setNewActual] = useState("");
  const [newExpected, setNewExpected] = useState("");
  const [newRepro, setNewRepro] = useState("");
  const [newRemediation, setNewRemediation] = useState("");
  const [creating, setCreating] = useState(false);

  // Attach evidence inline drawer
  const [showAttachForm, setShowAttachForm] = useState(false);
  const [evTitle, setEvTitle] = useState("");
  const [evType, setEvType] = useState("http_exchange");
  const [evContent, setEvContent] = useState("");
  const [existingEvidenceId, setExistingEvidenceId] = useState("");
  const [attaching, setAttaching] = useState(false);

  useEffect(() => {
    if (!program?.id) {
      setProgramEvidence([]);
      setSelectedFinding(null);
      return;
    }
    ipc.sendCommand<EvidenceSummary[]>("evidence.list", { program_id: program.id })
      .then((items) => setProgramEvidence(Array.isArray(items) ? items : []))
      .catch(() => setProgramEvidence([]));
  }, [program?.id, findings.length]);

  useEffect(() => {
    if (!selectedFinding) return;
    const updated = findings.find((f) => f.id === selectedFinding.id);
    if (updated) setSelectedFinding(updated);
  }, [findings, selectedFinding?.id]);

  useEffect(() => {
    setInspectedEvidence(null);
    setShowAttachForm(false);
    if (!program?.id || !selectedFinding?.id) {
      setDuplicates([]);
      return;
    }
    ipc.sendCommand<DuplicateSuggestion[]>("findings.duplicates", {
      program_id: program.id,
      finding_id: selectedFinding.id,
    })
      .then((items) => setDuplicates(Array.isArray(items) ? items : []))
      .catch(() => setDuplicates([]));
  }, [program?.id, selectedFinding?.id]);

  const handleUpdateStatus = async () => {
    if (!selectedFinding || !reviewNote.trim()) return;

    setError("");
    setNotice("");
    try {
      await ipc.sendCommand("findings.update_status", {
        finding_id: selectedFinding.id,
        new_status: reviewAction,
        review_reason: reviewNote.trim(),
      });
      setReviewNote("");
      setNotice(`Updated finding status to "${reviewAction.replace("_", " ")}".`);
      await onRefreshFindings();
      setSelectedFinding(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update finding status.");
    }
  };

  const handleCreateFinding = async () => {
    if (!program?.id || !newTitle.trim() || !newCategory.trim() || creating) return;
    setCreating(true);
    setError("");
    setNotice("");
    try {
      const created = await ipc.sendCommand<Finding & { potential_duplicates?: DuplicateSuggestion[] }>("findings.create", {
        program_id: program.id,
        title: newTitle.trim(),
        category: newCategory.trim(),
        severity: newSeverity,
        confidence: newConfidence,
        impact: newImpact.trim() || undefined,
        actual_behavior: newActual.trim() || undefined,
        expected_behavior: newExpected.trim() || undefined,
        reproduction_steps_md: newRepro.trim() || undefined,
        remediation_md: newRemediation.trim() || undefined,
      });
      setNewTitle("");
      setNewImpact("");
      setNewActual("");
      setNewExpected("");
      setNewRepro("");
      setNewRemediation("");
      setShowCreateModal(false);
      setNotice(
        created.potential_duplicates?.length
          ? `Finding recorded as candidate (${created.potential_duplicates.length} potential duplicate(s) flagged). Attach evidence before verifying.`
          : "Finding recorded as candidate. Attach evidence before marking verified.",
      );
      await onRefreshFindings();
      setSelectedFinding(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create finding.");
    } finally {
      setCreating(false);
    }
  };

  const handleCreateAndLinkEvidence = async () => {
    if (!program?.id || !selectedFinding || !evTitle.trim() || !evContent.trim() || attaching) return;
    setAttaching(true);
    setError("");
    setNotice("");
    try {
      const created = await ipc.sendCommand<EvidenceSummary>("evidence.create", {
        program_id: program.id,
        evidence_type: evType,
        title: evTitle.trim(),
        content: evContent,
        source_ref: `finding:${selectedFinding.id}`,
      });
      const updated = await ipc.sendCommand<Finding>("findings.link_evidence", {
        program_id: program.id,
        finding_id: selectedFinding.id,
        evidence_id: created.id,
      });
      setEvTitle("");
      setEvContent("");
      setShowAttachForm(false);
      setSelectedFinding(updated);
      setNotice("Redacted evidence saved with SHA-256 hash and linked to this finding.");
      await onRefreshFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to attach evidence.");
    } finally {
      setAttaching(false);
    }
  };

  const handleLinkExistingEvidence = async () => {
    if (!program?.id || !selectedFinding || !existingEvidenceId || attaching) return;
    setAttaching(true);
    setError("");
    try {
      const updated = await ipc.sendCommand<Finding>("findings.link_evidence", {
        program_id: program.id,
        finding_id: selectedFinding.id,
        evidence_id: existingEvidenceId,
      });
      setExistingEvidenceId("");
      setSelectedFinding(updated);
      setNotice("Existing evidence linked to this finding.");
      await onRefreshFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to link evidence.");
    } finally {
      setAttaching(false);
    }
  };

  const handleInspectEvidence = async (evidenceId: string) => {
    if (!program?.id) return;
    try {
      const detail = await ipc.sendCommand<EvidenceDetail>("evidence.get_content", {
        program_id: program.id,
        evidence_id: evidenceId,
      });
      setInspectedEvidence(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to read evidence blob.");
    }
  };

  return (
    <div className="page-body">
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "1rem", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>
            Findings Triage Workbench {program ? `— ${program.name}` : ""}
          </h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Candidate authorization flaws require explicit human review and cryptographic evidence before release.
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowCreateModal(true)} disabled={!program}>
          <Plus size={16} /> New Finding
        </button>
      </div>

      {error && <div className="notice notice-error" role="alert">{error}</div>}
      {notice && <div className="notice notice-info" role="status">{notice}</div>}

      <div style={{ display: "grid", gridTemplateColumns: selectedFinding ? "1.4fr 1fr" : "1fr", gap: "1.5rem" }}>
        {/* Findings Table */}
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Taxonomy</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-muted)" }}>
                    {searchQuery.trim()
                      ? `No findings match "${searchQuery.trim()}". Clear the search to view all recorded findings.`
                      : "No findings recorded for this program. Click 'New Finding' or run a scoped check to record candidates."}
                  </td>
                </tr>
              ) : (
                findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    style={{ cursor: "pointer", background: selectedFinding?.id === f.id ? "var(--bg-surface)" : undefined }}
                  >
                    <td style={{ fontWeight: 600 }}>{f.title}</td>
                    <td><span className="badge badge-unrated">{f.category}</span></td>
                    <td><span className={`badge badge-${f.severity}`}>{f.severity}</span></td>
                    <td>{f.confidence}</td>
                    <td>
                      <div className="finding-taxonomy-tags">
                        {[...(f.taxonomy?.cwe || []), ...(f.taxonomy?.owasp_top_10 || [])].map((tag) => (
                          <a key={tag.id} href={tag.url} target="_blank" rel="noreferrer" title={tag.title}>{tag.id}</a>
                        ))}
                        {f.taxonomy?.mitre_attack?.map((tag) => (
                          <a key={tag.id} href={tag.url} target="_blank" rel="noreferrer" title={tag.title}>ATT&amp;CK {tag.id}</a>
                        ))}
                        {(!f.taxonomy || (!f.taxonomy.cwe.length && !f.taxonomy.owasp_top_10.length && !f.taxonomy.mitre_attack.length)) && <small>Unmapped</small>}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          f.status === "verified"
                            ? "badge-in-scope"
                            : f.status === "false_positive"
                            ? "badge-out-of-scope"
                            : "badge-medium"
                        }`}
                      >
                        {f.status.replace("_", " ")}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Finding Detail & Human Review Drawer */}
        {selectedFinding && (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
              <h3 style={{ fontSize: "1rem", fontWeight: 600 }}>Triage &amp; Human Verification</h3>
              <button
                onClick={() => setSelectedFinding(null)}
                style={{ background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: "0.8rem", fontSize: "0.85rem" }}>
              <div>
                <label className="form-label">Finding Title</label>
                <div style={{ fontWeight: 600 }}>{selectedFinding.title}</div>
              </div>

              {duplicates.length > 0 && (
                <div className="notice notice-warning" style={{ margin: 0 }}>
                  <ShieldAlert size={15} />
                  <span>
                    Potential duplicate(s) detected: {duplicates.map((d) => `${d.reason} (${Math.round(d.similarity_score * 100)}%)`).join("; ")}
                  </span>
                </div>
              )}

              <div>
                <label className="form-label">Observed Impact</label>
                <p style={{ color: "var(--text-secondary)" }}>{selectedFinding.impact || "Not documented."}</p>
              </div>

              {(selectedFinding.actual_behavior || selectedFinding.expected_behavior) && (
                <div>
                  <label className="form-label">Actual vs. Expected Behavior</label>
                  <p style={{ color: "var(--text-secondary)", fontSize: "0.8rem" }}>
                    <strong>Actual:</strong> {selectedFinding.actual_behavior || "N/A"}<br />
                    <strong>Expected:</strong> {selectedFinding.expected_behavior || "N/A"}
                  </p>
                </div>
              )}

              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem" }}>
                  <label className="form-label">Linked Evidence ({selectedFinding.evidence_ids.length})</label>
                  <button
                    className="btn btn-secondary"
                    style={{ padding: "2px 8px", fontSize: "0.75rem" }}
                    onClick={() => setShowAttachForm((v) => !v)}
                  >
                    <FilePlus2 size={12} /> {showAttachForm ? "Close" : "Attach Evidence"}
                  </button>
                </div>
                <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", marginTop: "4px" }}>
                  {selectedFinding.evidence_ids.length === 0 ? (
                    <span style={{ color: "var(--error)", fontSize: "0.75rem" }}>No evidence linked!</span>
                  ) : (
                    selectedFinding.evidence_ids.map((eid) => (
                      <button
                        key={eid}
                        type="button"
                        onClick={() => void handleInspectEvidence(eid)}
                        className="badge badge-unrated"
                        style={{ fontFamily: "var(--font-mono)", cursor: "pointer", border: "1px solid var(--border)" }}
                        title="Click to inspect redacted evidence content"
                      >
                        {eid.slice(0, 14)}
                      </button>
                    ))
                  )}
                </div>

                {inspectedEvidence && (
                  <div style={{ marginTop: "0.5rem", padding: "0.6rem", background: "var(--bg-primary)", borderRadius: "var(--radius-sm)", border: "1px solid var(--border)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.75rem", marginBottom: "0.3rem" }}>
                      <strong>{inspectedEvidence.title}</strong>
                      <span style={{ color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>SHA-256: {inspectedEvidence.content_sha256.slice(0, 12)}…</span>
                    </div>
                    <pre className="code-panel" style={{ maxHeight: "140px", margin: 0 }}>{inspectedEvidence.content || "(empty)"}</pre>
                  </div>
                )}

                {showAttachForm && (
                  <div style={{ marginTop: "0.6rem", padding: "0.75rem", background: "var(--bg-primary)", borderRadius: "var(--radius-md)", border: "1px solid var(--border)", display: "flex", flexDirection: "column", gap: "0.5rem" }}>
                    <strong style={{ fontSize: "0.8rem" }}>Record New Redacted Evidence</strong>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="Evidence title (e.g. HTTP 200 cross-tenant response)"
                      value={evTitle}
                      onChange={(e) => setEvTitle(e.target.value)}
                    />
                    <select className="form-input" value={evType} onChange={(e) => setEvType(e.target.value)}>
                      <option value="http_exchange">HTTP Exchange</option>
                      <option value="log_snippet">Log / Reproduction Snippet</option>
                      <option value="tool_output">Tool Output</option>
                      <option value="file">File Excerpt</option>
                    </select>
                    <textarea
                      className="form-input"
                      rows={3}
                      placeholder="Paste raw HTTP exchange or reproduction log (tokens/cookies are automatically redacted)..."
                      value={evContent}
                      onChange={(e) => setEvContent(e.target.value)}
                    />
                    <button
                      className="btn btn-primary"
                      onClick={() => void handleCreateAndLinkEvidence()}
                      disabled={!evTitle.trim() || !evContent.trim() || attaching}
                    >
                      {attaching ? "Saving…" : "Save & Link Evidence"}
                    </button>

                    {programEvidence.length > 0 && (
                      <div style={{ display: "flex", gap: "0.4rem", paddingTop: "0.4rem", borderTop: "1px solid var(--border)" }}>
                        <select
                          className="form-input"
                          value={existingEvidenceId}
                          onChange={(e) => setExistingEvidenceId(e.target.value)}
                          style={{ flex: 1 }}
                        >
                          <option value="">Or link existing evidence…</option>
                          {programEvidence.map((item) => (
                            <option key={item.id} value={item.id}>{item.title} ({item.evidence_type})</option>
                          ))}
                        </select>
                        <button
                          className="btn btn-secondary"
                          onClick={() => void handleLinkExistingEvidence()}
                          disabled={!existingEvidenceId || attaching}
                        >
                          <Link2 size={12} /> Link
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div>
                <label className="form-label">Taxonomy mapping · {selectedFinding.taxonomy?.confidence || "none"} confidence</label>
                <p style={{ color: "var(--text-secondary)", fontSize: "0.75rem" }}>{selectedFinding.taxonomy?.rationale || "No taxonomy result is available."}</p>
                <p style={{ color: "var(--text-muted)", fontSize: "0.72rem", marginTop: 4 }}>
                  The current classifier never auto-assigns MITRE ATT&amp;CK techniques. Any ATT&amp;CK mapping requires analyst-confirmed adversary-behavior evidence; vulnerability labels alone are insufficient.
                </p>
              </div>

              {/* Review Action */}
              <div style={{ marginTop: "0.75rem", padding: "1rem", background: "var(--bg-surface)", borderRadius: "var(--radius-md)", border: "1px solid var(--border)" }}>
                <label className="form-label">Decision &amp; Verification Reason (Mandatory)</label>
                <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.5rem" }}>
                  <select
                    className="form-input"
                    value={reviewAction}
                    onChange={(e) => setReviewAction(e.target.value)}
                    style={{ width: "160px" }}
                  >
                    <option value="verified" disabled={selectedFinding.evidence_ids.length === 0}>
                      {selectedFinding.evidence_ids.length === 0 ? "Mark as Verified (evidence required)" : "Mark as Verified"}
                    </option>
                    <option value="false_positive">Mark False Positive</option>
                    <option value="accepted_risk">Mark Accepted Risk</option>
                    <option value="needs_review">Needs More Review</option>
                  </select>
                </div>
                <textarea
                  className="form-input"
                  rows={3}
                  placeholder="Document reproduction steps, tool version, and verification evidence..."
                  value={reviewNote}
                  onChange={(e) => setReviewNote(e.target.value)}
                  style={{ marginBottom: "0.5rem" }}
                />
                <button
                  className="btn btn-primary"
                  style={{ width: "100%", justifyContent: "center" }}
                  onClick={handleUpdateStatus}
                  disabled={
                    !reviewNote.trim() ||
                    (reviewAction === "verified" && selectedFinding.evidence_ids.length === 0)
                  }
                >
                  Confirm Review Decision
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Create Finding Modal */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "560px", width: "92vw" }}>
            <h3 style={{ marginBottom: "1rem" }}>Record New Candidate Finding</h3>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.7rem" }}>
              <div>
                <label className="form-label">Title</label>
                <input
                  type="text"
                  className="form-input"
                  placeholder="e.g. Broken Object Level Authorization on GET /api/v1/orders/{id}"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                />
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "0.5rem" }}>
                <div>
                  <label className="form-label">Category</label>
                  <input
                    type="text"
                    className="form-input"
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">Severity</label>
                  <select className="form-input" value={newSeverity} onChange={(e) => setNewSeverity(e.target.value as Finding["severity"])}>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                    <option value="unrated">Unrated</option>
                  </select>
                </div>
                <div>
                  <label className="form-label">Confidence</label>
                  <select className="form-input" value={newConfidence} onChange={(e) => setNewConfidence(e.target.value as Finding["confidence"])}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="confirmed">Confirmed</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="form-label">Impact</label>
                <textarea className="form-input" rows={2} placeholder="Describe authorization or security impact..." value={newImpact} onChange={(e) => setNewImpact(e.target.value)} />
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.5rem" }}>
                <div>
                  <label className="form-label">Actual Behavior</label>
                  <input type="text" className="form-input" placeholder="Returned 200 with Tenant B record" value={newActual} onChange={(e) => setNewActual(e.target.value)} />
                </div>
                <div>
                  <label className="form-label">Expected Behavior</label>
                  <input type="text" className="form-input" placeholder="HTTP 403 Forbidden" value={newExpected} onChange={(e) => setNewExpected(e.target.value)} />
                </div>
              </div>
              <div>
                <label className="form-label">Steps to Reproduce (Markdown)</label>
                <textarea className="form-input" rows={2} placeholder="1. Authenticate as User A..." value={newRepro} onChange={(e) => setNewRepro(e.target.value)} />
              </div>
              <div>
                <label className="form-label">Recommended Remediation</label>
                <textarea className="form-input" rows={2} placeholder="Enforce tenant ownership check server-side..." value={newRemediation} onChange={(e) => setNewRemediation(e.target.value)} />
              </div>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem", marginTop: "1.25rem" }}>
              <button className="btn btn-secondary" onClick={() => setShowCreateModal(false)}>Cancel</button>
              <button className="btn btn-primary" onClick={() => void handleCreateFinding()} disabled={!newTitle.trim() || !newCategory.trim() || creating}>
                {creating ? "Saving…" : "Create Candidate Finding"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
