import React, { useEffect, useState } from "react";
import { ClipboardList, Play, ShieldAlert } from "lucide-react";
import { AuthCompareResult, Program, ipc } from "../services/ipc";

interface TestPlannerPageProps {
  program?: Program;
}
interface PlannedTest {
  asset_id: string;
  asset_value: string;
  test_id: string;
  title: string;
  stage: string;
  tool_id: string;
  rationale: string;
  priority: number;
  active: boolean;
  requires_approval: boolean;
  prerequisites: string[];
}

export const TestPlannerPage: React.FC<TestPlannerPageProps> = ({ program }) => {
  const [plan, setPlan] = useState<PlannedTest[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Scoped Auth Matrix Replay Lab state
  const [replayUrl, setReplayUrl] = useState("");
  const [replayMethod, setReplayMethod] = useState("GET");
  const [replayBody, setReplayBody] = useState("");
  const [userAHeaders, setUserAHeaders] = useState('{"Authorization": "Bearer user-a-token"}');
  const [userBHeaders, setUserBHeaders] = useState('{"Authorization": "Bearer user-b-token"}');
  const [saveEvidence, setSaveEvidence] = useState(true);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [replayBusy, setReplayBusy] = useState(false);
  const [replayError, setReplayError] = useState("");
  const [replayResult, setReplayResult] = useState<AuthCompareResult | null>(null);
  const [batchUrls, setBatchUrls] = useState("");
  const [batchResult, setBatchResult] = useState<{
    tested_count: number;
    flagged_count: number;
    created_findings: Array<{ finding_id: string; title: string; evidence_id: string }>;
    skipped_out_of_scope: string[];
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (!program?.id) {
      setPlan([]);
      return () => {
        cancelled = true;
      };
    }
    setLoading(true);
    setError(null);
    ipc
      .sendCommand<PlannedTest[]>("planner.plan", { program_id: program.id })
      .then((items) => {
        if (!cancelled) setPlan(items);
      })
      .catch((reason) => {
        if (!cancelled) setError(reason instanceof Error ? reason.message : "Planner request failed");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [program?.id]);

  const runAuthCompare = async () => {
    if (!program?.id || !replayUrl.trim() || replayBusy) return;
    setReplayBusy(true);
    setReplayError("");
    setReplayResult(null);
    try {
      const headersA = JSON.parse(userAHeaders || "{}");
      const headersB = JSON.parse(userBHeaders || "{}");
      const res = await ipc.sendCommand<AuthCompareResult>("lab.auth_compare", {
        program_id: program.id,
        url: replayUrl.trim(),
        method: replayMethod,
        body: replayBody.trim() ? replayBody : undefined,
        identities: [
          { label: "Identity A (Owner)", headers: headersA },
          { label: "Identity B (Other)", headers: headersB },
          { label: "Anonymous", headers: {} },
        ],
        save_evidence: saveEvidence,
        allow_private_networks: allowPrivate,
      });
      setReplayResult(res);
    } catch (err) {
      setReplayError(err instanceof Error ? err.message : "Scoped replay failed.");
    } finally {
      setReplayBusy(false);
    }
  };

  const runBatchAuthMatrix = async () => {
    if (!program?.id || replayBusy) return;
    setReplayBusy(true);
    setReplayError("");
    setBatchResult(null);
    try {
      const headersA = JSON.parse(userAHeaders || "{}");
      const headersB = JSON.parse(userBHeaders || "{}");
      const customUrls = batchUrls
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((url) => ({ method: replayMethod, url }));
      const res = await ipc.sendCommand<NonNullable<typeof batchResult>>("lab.auth_matrix_batch", {
        program_id: program.id,
        ...(customUrls.length ? { endpoints: customUrls } : {}),
        identities: [
          { label: "Identity A (Owner)", headers: headersA },
          { label: "Identity B (Other)", headers: headersB },
          { label: "Anonymous", headers: {} },
        ],
        create_candidates: saveEvidence,
        allow_private_networks: allowPrivate,
      });
      setBatchResult(res);
    } catch (err) {
      setReplayError(err instanceof Error ? err.message : "Batch Auth-Matrix scan failed.");
    } finally {
      setReplayBusy(false);
    }
  };

  return (
    <div className="page-body">
      <div style={{ marginBottom: "1.5rem" }}>
        <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Authorization Test Planner</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>
          Evidence-backed recommendations{program ? ` for ${program.name}` : ""} and scoped multi-identity replay comparison.
        </p>
      </div>

      {!program && (
        <div className="card empty-state">
          <ClipboardList size={30} />
          <h3>No program selected</h3>
          <p>Select an authorized program before generating a plan or running a scoped replay.</p>
        </div>
      )}

      {loading && (
        <div className="card">
          <p className="muted">Loading the engine-backed plan…</p>
        </div>
      )}
      {error && (
        <div className="notice notice-error">
          <ShieldAlert size={16} /> {error}
        </div>
      )}
      {!loading && !error && program && plan.length === 0 && (
        <div className="card empty-state">
          <ClipboardList size={30} />
          <h3>No eligible tests</h3>
          <p>The engine found no in-scope assets requiring a new recommendation.</p>
        </div>
      )}
      {!loading && !error && plan.length > 0 && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", alignItems: "center", marginBottom: "1rem" }}>
            <h3>Engine-generated plan</h3>
            <span className="badge badge-in-scope">{plan.length} recommendations</span>
          </div>
          {plan.map((item) => (
            <div key={item.test_id} className="finding-preview" style={{ display: "grid", gap: ".35rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", flexWrap: "wrap" }}>
                <strong>{item.title}</strong>
                <span className="badge badge-info">Priority {item.priority}</span>
              </div>
              <span style={{ color: "var(--text-muted)", fontSize: ".78rem" }}>
                {item.asset_value} · {item.tool_id} · {item.stage}
              </span>
              <p>{item.rationale}</p>
              <small style={{ color: "var(--text-muted)" }}>Approval required · prerequisites: {item.prerequisites.join(", ")}</small>
            </div>
          ))}
        </div>
      )}

      {/* Scoped Auth Matrix Replay Lab */}
      <div className="card" style={{ marginTop: "1.25rem" }}>
        <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: ".4rem" }}>Scoped Auth Matrix Replay Lab (BOLA / IDOR)</h3>
        <p style={{ color: "var(--text-secondary)", fontSize: ".82rem", marginBottom: ".85rem" }}>
          Uses the DNS-pinned, redirect-validated <code>HardenedHttpClient</code> to compare responses across Identity A, Identity B, and Anonymous. All credentials are redacted before display or storage.
        </p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginBottom: ".65rem" }}>
          <select className="form-input" style={{ width: "110px" }} value={replayMethod} onChange={(e) => setReplayMethod(e.target.value)} disabled={!program || replayBusy}>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
          </select>
          <input
            type="text"
            className="form-input"
            style={{ flex: "1 1 260px" }}
            placeholder="https://api.example.com/v1/orders/42"
            value={replayUrl}
            onChange={(e) => setReplayUrl(e.target.value)}
            disabled={!program || replayBusy}
          />
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: ".6rem", marginBottom: ".65rem" }}>
          <div>
            <label className="form-label">Identity A Headers (JSON)</label>
            <textarea className="form-input" rows={2} value={userAHeaders} onChange={(e) => setUserAHeaders(e.target.value)} disabled={!program || replayBusy} />
          </div>
          <div>
            <label className="form-label">Identity B Headers (JSON)</label>
            <textarea className="form-input" rows={2} value={userBHeaders} onChange={(e) => setUserBHeaders(e.target.value)} disabled={!program || replayBusy} />
          </div>
        </div>
        {["POST", "PUT", "PATCH", "DELETE"].includes(replayMethod) && (
          <div style={{ marginBottom: ".65rem" }}>
            <label className="form-label">Optional Request Body</label>
            <textarea className="form-input" rows={2} value={replayBody} onChange={(e) => setReplayBody(e.target.value)} disabled={!program || replayBusy} />
          </div>
        )}
        <div style={{ display: "flex", flexWrap: "wrap", gap: "1rem", alignItems: "center", marginBottom: ".75rem", fontSize: ".8rem" }}>
          <label style={{ display: "flex", alignItems: "center", gap: ".35rem", cursor: "pointer" }}>
            <input type="checkbox" checked={saveEvidence} onChange={(e) => setSaveEvidence(e.target.checked)} />
            Save redacted comparison as Evidence
          </label>
          <label style={{ display: "flex", alignItems: "center", gap: ".35rem", cursor: "pointer" }}>
            <input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} />
            Allow private/local lab IPs (e.g. 127.0.0.1)
          </label>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".6rem" }}>
          <button className="btn btn-primary" onClick={() => void runAuthCompare()} disabled={!program || !replayUrl.trim() || replayBusy}>
            <Play size={14} /> {replayBusy ? "Replaying within scope…" : "Run Single Auth Comparison"}
          </button>
          <button className="btn btn-secondary" onClick={() => void runBatchAuthMatrix()} disabled={!program || replayBusy}>
            <Play size={14} /> {replayBusy ? "Running matrix…" : "Run Batch BOLA Matrix (Up to 25 Endpoints)"}
          </button>
        </div>

        <div style={{ marginTop: ".75rem" }}>
          <label className="form-label">Batch Endpoints (optional — one URL per line, or leave empty to auto-test recorded in-scope URLs)</label>
          <textarea
            className="form-input"
            rows={2}
            placeholder={"https://api.example.com/v1/orders/1\nhttps://api.example.com/v1/users/2"}
            value={batchUrls}
            onChange={(e) => setBatchUrls(e.target.value)}
            disabled={!program || replayBusy}
          />
        </div>

        {batchResult && (
          <div className="notice notice-info" style={{ marginTop: ".75rem" }}>
            Batch Auth-Matrix: tested <strong>{batchResult.tested_count}</strong> endpoint(s), flagged <strong>{batchResult.flagged_count}</strong> potential BOLA/access-control issue(s), created <strong>{batchResult.created_findings.length}</strong> evidence-backed candidate finding(s).
            {batchResult.skipped_out_of_scope.length > 0 && <> ({batchResult.skipped_out_of_scope.length} out-of-scope skipped)</>}
          </div>
        )}

        {replayError && <div className="notice notice-error" role="alert" style={{ marginTop: ".75rem" }}>{replayError}</div>}

        {replayResult && (
          <div style={{ marginTop: "1rem", display: "grid", gap: ".75rem" }}>
            <div className="notice notice-info">
              {replayResult.notice}
              {replayResult.evidence_id && <> · Saved Evidence ID: <code>{replayResult.evidence_id}</code></>}
            </div>
            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Comparison</th>
                    <th>Statuses</th>
                    <th>Length Delta</th>
                    <th>Similarity</th>
                    <th>Signal</th>
                  </tr>
                </thead>
                <tbody>
                  {replayResult.comparisons.map((c, idx) => (
                    <tr key={idx}>
                      <td>{c.baseline} vs {c.compared}</td>
                      <td>{c.baseline_status} / {c.compared_status}</td>
                      <td>{c.length_delta_bytes >= 0 ? `+${c.length_delta_bytes}` : c.length_delta_bytes} B</td>
                      <td>{Math.round(c.body_similarity * 100)}%</td>
                      <td>
                        <span className={`badge ${c.review_signal === "potential_access_control_review" ? "badge-high" : "badge-in-scope"}`}>
                          {c.review_signal.replace(/_/g, " ")}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
