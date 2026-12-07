import React, { useEffect, useState } from "react";
import { GitCompare } from "lucide-react";
import { Asset, AssetDiffResult, AssetObservation, Program, ipc } from "../services/ipc";

interface AssetsPageProps {
  program?: Program;
  assets: Asset[];
  searchQuery?: string;
}

export const AssetsPage: React.FC<AssetsPageProps> = ({ program, assets, searchQuery = "" }) => {
  const [filterType, setFilterType] = useState<string>("all");
  const [filterScope, setFilterScope] = useState<string>("all");
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [observations, setObservations] = useState<AssetObservation[]>([]);
  const [observationsLoading, setObservationsLoading] = useState(false);
  const [observationsError, setObservationsError] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const [diffResult, setDiffResult] = useState<AssetDiffResult | null>(null);
  const [diffBusy, setDiffBusy] = useState(false);
  const [diffError, setDiffError] = useState("");

  useEffect(() => {
    setSelectedAsset(null);
    setDiffResult(null);
    setDiffError("");
  }, [program?.id]);

  const runAssetDiff = async () => {
    if (!program?.id || diffBusy) return;
    setDiffBusy(true);
    setDiffError("");
    try {
      const result = await ipc.sendCommand<AssetDiffResult>("assets.diff", { program_id: program.id });
      setDiffResult(result);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : "Unable to calculate asset diff.");
    } finally {
      setDiffBusy(false);
    }
  };

  useEffect(() => {
    if (!selectedAsset || !program?.id) {
      setObservations([]);
      setObservationsLoading(false);
      setObservationsError(false);
      return;
    }

    let cancelled = false;
    setObservationsLoading(true);
    setObservationsError(false);
    ipc.sendCommand<AssetObservation[]>("assets.observations", {
      program_id: program.id,
      asset_id: selectedAsset.id,
    }).then((items) => {
      if (!cancelled) setObservations(items);
    }).catch(() => {
      if (!cancelled) {
        setObservations([]);
        setObservationsError(true);
      }
    }).finally(() => {
      if (!cancelled) setObservationsLoading(false);
    });

    return () => { cancelled = true; };
  }, [program?.id, selectedAsset?.id, reloadKey]);

  const filtered = assets.filter((a) => {
    if (filterType !== "all" && a.asset_type !== filterType) return false;
    if (filterScope !== "all" && a.scope_status !== filterScope) return false;
    return true;
  });

  return (
    <div className="page-body">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>
            Asset Inventory {program ? `— ${program.name}` : ""}
          </h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Discovered subdomains, web endpoints, API routes, and network services.
          </p>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
          <button
            className="btn btn-secondary"
            onClick={() => void runAssetDiff()}
            disabled={!program || diffBusy}
            style={{ fontSize: "0.8rem" }}
          >
            <GitCompare size={14} /> {diffBusy ? "Computing diff…" : "Asset Diff"}
          </button>
          <select
            className="form-input"
            value={filterScope}
            onChange={(e) => setFilterScope(e.target.value)}
            style={{ width: "130px", fontSize: "0.8rem" }}
          >
            <option value="all">All Scopes</option>
            <option value="in_scope">In Scope Only</option>
            <option value="out_of_scope">Out of Scope</option>
          </select>
          <select
            className="form-input"
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            style={{ width: "130px", fontSize: "0.8rem" }}
          >
            <option value="all">All Types</option>
            <option value="subdomain">Subdomain</option>
            <option value="url">URL</option>
            <option value="endpoint">API Endpoint</option>
          </select>
        </div>
      </div>

      {diffError && <div className="notice notice-warning" role="alert" style={{ marginBottom: "1rem" }}>{diffError}</div>}
      {diffResult && (
        <div className="card" style={{ marginBottom: "1.25rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.5rem" }}>
            <h3 style={{ fontSize: "0.95rem", fontWeight: 600 }}>Asset Change Summary</h3>
            <button
              onClick={() => setDiffResult(null)}
              aria-label="Close asset diff"
              style={{ background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
            >
              ✕
            </button>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.6rem", marginBottom: "0.5rem" }}>
            <span className="badge badge-in-scope">{diffResult.summary.new_count} newly seen</span>
            <span className="badge badge-unrated">{diffResult.summary.retained_count} recurring</span>
            <span className="badge badge-medium">{diffResult.summary.missing_count} unobserved</span>
          </div>
          <p style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>{diffResult.summary.measurement_quality_note}</p>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: selectedAsset ? "1fr 340px" : "1fr", gap: "1.5rem" }}>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Asset Value</th>
                <th>Type</th>
                <th>Scope Status</th>
                <th>Importance</th>
                <th>Discovered</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-muted)" }}>
                    {searchQuery.trim() ? `No assets match "${searchQuery.trim()}". Clear the search to view all recorded assets.` : "No assets are recorded yet. Import a HAR/OpenAPI file and save it to the workspace DB, or run a scoped recon job."}
                  </td>
                </tr>
              ) : (
                filtered.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelectedAsset(a)}
                    style={{ cursor: "pointer", background: selectedAsset?.id === a.id ? "var(--bg-surface)" : undefined }}
                  >
                    <td style={{ fontFamily: "var(--font-mono)", fontWeight: 500 }}>{a.display_value}</td>
                    <td><span className="badge badge-unrated">{a.asset_type}</span></td>
                    <td>
                      <span className={`badge ${a.scope_status === "in_scope" ? "badge-in-scope" : "badge-out-of-scope"}`}>
                        {a.scope_status.replace("_", " ")}
                      </span>
                    </td>
                    <td>⭐ {a.importance}</td>
                    <td style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>
                      {new Date(a.created_at).toLocaleDateString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {selectedAsset && (
          <div className="card" style={{ height: "fit-content" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
              <h3 style={{ fontSize: "1rem", fontWeight: 600 }}>Asset Details</h3>
              <button
                onClick={() => setSelectedAsset(null)}
                aria-label="Close asset details"
                style={{ background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>
            <div style={{ fontSize: "0.85rem", display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <div>
                <label className="form-label">Canonical Representation</label>
                <div style={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>{selectedAsset.canonical_value}</div>
              </div>
              <div>
                <label className="form-label">Asset Type</label>
                <div>{selectedAsset.asset_type.toUpperCase()}</div>
              </div>
              <div>
                <label className="form-label">Authorization Scope</label>
                <span className={`badge ${selectedAsset.scope_status === "in_scope" ? "badge-in-scope" : "badge-out-of-scope"}`}>
                  {selectedAsset.scope_status}
                </span>
              </div>
              <div>
                <label className="form-label">First Seen</label>
                <div style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>{selectedAsset.first_seen_at || selectedAsset.created_at}</div>
              </div>

              <section aria-label="Observation provenance" style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: "0.9rem", marginTop: "0.2rem" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.6rem" }}>
                  <h4 style={{ margin: 0, fontSize: "0.9rem", fontWeight: 600 }}>Observation Provenance</h4>
                  <span style={{ color: "var(--text-muted)", fontSize: "0.68rem" }}>latest 200</span>
                </div>
                {observationsLoading ? (
                  <div role="status" style={{ color: "var(--text-muted)", fontSize: "0.78rem" }}>Loading stored provenance…</div>
                ) : observationsError ? (
                  <div role="alert" style={{ fontSize: "0.78rem" }}>
                    <div style={{ color: "var(--text-muted)", marginBottom: "0.4rem" }}>Could not load provenance from the local engine.</div>
                    <button className="btn btn-secondary" onClick={() => setReloadKey((value) => value + 1)}>Retry</button>
                  </div>
                ) : observations.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: "0.78rem" }}>
                    No observations are recorded for this asset yet. This view displays stored records only; it does not query OSINT providers.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "0.65rem" }}>
                    {observations.map((observation) => {
                      const summary = observation.summary_json || {};
                      const collector = typeof summary.collector_name === "string" ? summary.collector_name : "";
                      const observedDate = new Date(observation.observed_at);
                      const observedLabel = Number.isNaN(observedDate.getTime())
                        ? observation.observed_at
                        : observedDate.toLocaleString();
                      return (
                        <article key={observation.id} style={{ border: "1px solid var(--border-subtle)", borderRadius: "8px", padding: "0.65rem", display: "grid", gap: "0.45rem" }}>
                          <div><span className="badge badge-unrated">{observation.source_type.toUpperCase()}</span></div>
                          <div>
                            <label className="form-label">{observation.source_type === "osint" ? "Provider Source" : "Source"}</label>
                            <div style={{ wordBreak: "break-word" }}>{observation.source_name}</div>
                          </div>
                          {collector && collector !== observation.source_name && (
                            <div>
                              <label className="form-label">Collector</label>
                              <div>{collector}</div>
                            </div>
                          )}
                          <div>
                            <label className="form-label">Collected At</label>
                            <time dateTime={observation.observed_at} style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>{observedLabel}</time>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
