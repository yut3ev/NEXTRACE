import React, { useMemo, useRef, useState } from "react";
import { Database, FileUp, ShieldCheck } from "lucide-react";
import { Program, ipc } from "../services/ipc";
import { analyzeApiIntelligence } from "../services/apiIntelligence";

interface TrafficPageProps { program?: Program; onRefreshData?: () => void; }
interface Exchange {
  id: string;
  method: string;
  url: string;
  status: number | string;
  duration: string;
  headers: Record<string, string>;
  responseBody: string;
}
interface ImportedDocument { name: string; kind: "har" | "openapi"; document: any; rawText: string; }
const MAX_IMPORT_BYTES = 10 * 1024 * 1024;
const SECRET = /(authorization|proxy-authorization|cookie|set-cookie|token|api[-_]?key|password|secret|session)/i;
const redact = (v: unknown): string => {
  let value = typeof v === "string" ? v : JSON.stringify(v ?? "");
  value = value.replace(/(https?:\/\/)[^/@\s]+@/gi, "$1[REDACTED]@");
  value = value.replace(/([?&](?:access_token|refresh_token|token|api[_-]?key|password|secret|client_secret|session(?:id)?|auth)=)[^&#\s]*/gi, "$1[REDACTED]");
  value = value.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]");
  value = value.replace(/("(?:access_token|refresh_token|token|api_key|password|secret|client_secret)"\s*:\s*")[^"]*(")/gi, "$1[REDACTED]$2");
  value = value.replace(/((?:api[_-]?key|token|password|secret|session(?:id)?|authorization)\s*[:=]\s*)[^\s,;&]+/gi, "$1[REDACTED]");
  return value;
};
const parseHar = (d: any): Exchange[] => {
  if (!Array.isArray(d?.log?.entries)) throw new Error("Invalid HAR 1.2 document.");
  return d.log.entries.map((e: any, i: number) => ({
    id: "har-" + (i + 1),
    method: String(e.request?.method || "UNKNOWN"),
    url: redact(String(e.request?.url || "")),
    status: Number(e.response?.status ?? 0),
    duration: Math.max(0, Number(e.time || 0)).toFixed(0) + " ms",
    headers: Object.fromEntries((e.request?.headers || []).map((h: any) => [String(h.name), SECRET.test(String(h.name)) ? "[REDACTED]" : redact(h.value)])),
    responseBody: redact(e.response?.content?.text ?? "").slice(0, 20000),
  }));
};
const parseOpenApi = (d: any): Exchange[] => {
  if (!d?.paths || typeof d.paths !== "object") throw new Error("JSON is not an OpenAPI document with a paths object.");
  const rows: Exchange[] = [];
  for (const [path, methods] of Object.entries(d.paths)) {
    if (!methods || typeof methods !== "object") continue;
    for (const [method, op] of Object.entries(methods as Record<string, any>)) {
      if (!["get", "post", "put", "patch", "delete", "options", "head", "trace"].includes(method.toLowerCase())) continue;
      rows.push({
        id: "api-" + (rows.length + 1),
        method: method.toUpperCase(),
        url: redact(String(path)),
        status: "—",
        duration: "Not executed",
        headers: {},
        responseBody: JSON.stringify({ summary: op?.summary || "", operationId: op?.operationId || "" }, null, 2),
      });
    }
  }
  return rows;
};

export const TrafficPage: React.FC<TrafficPageProps> = ({ program, onRefreshData }) => {
  const ref = useRef<HTMLInputElement>(null);
  const [rows, setRows] = useState<Exchange[]>([]);
  const [documents, setDocuments] = useState<ImportedDocument[]>([]);
  const [selected, setSelected] = useState("");
  const [message, setMessage] = useState("No file imported. HAR and OpenAPI JSON are parsed locally.");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const active = useMemo(() => rows.find((x) => x.id === selected) || rows[0], [rows, selected]);
  const spec = documents.find((file) => file.kind === "openapi")?.document;
  const har = documents.find((file) => file.kind === "har")?.document;
  const intelligence = useMemo(() => spec ? analyzeApiIntelligence(spec, har) : undefined, [spec, har]);

  const load = async (files: FileList | null) => {
    if (!files?.length) return;
    setError("");
    try {
      if (files.length > 2) throw new Error("Import one OpenAPI JSON file and/or one HAR file at a time.");
      const nextDocuments: ImportedDocument[] = [];
      let nextRows: Exchange[] = [];
      for (const file of Array.from(files)) {
        if (file.size > MAX_IMPORT_BYTES) throw new Error(`${file.name} exceeds the 10 MiB local import limit.`);
        const rawText = await file.text();
        const document = JSON.parse(rawText);
        const kind = Array.isArray(document?.log?.entries) ? "har" : document?.paths && typeof document.paths === "object" ? "openapi" : null;
        if (!kind) throw new Error(`${file.name} is neither a HAR 1.2 log nor an OpenAPI JSON document.`);
        if (nextDocuments.some((item) => item.kind === kind)) throw new Error(`Choose no more than one ${kind === "har" ? "HAR" : "OpenAPI"} file.`);
        nextDocuments.push({ name: file.name, kind, document, rawText });
        nextRows = [...nextRows, ...(kind === "har" ? parseHar(document) : parseOpenApi(document))];
      }
      setDocuments(nextDocuments);
      setRows(nextRows);
      setSelected(nextRows[0]?.id || "");
      setMessage(`${nextDocuments.map((item) => `${item.name} (${item.kind.toUpperCase()})`).join(" + ")}: ${nextRows.length} records parsed locally. Use "Save to Workspace DB" to persist assets behind the engine ScopeGuard.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to parse file.");
      setRows([]);
      setDocuments([]);
      setSelected("");
    }
  };

  const persistToDatabase = async () => {
    if (!program?.id || !documents.length || saving) return;
    setSaving(true);
    setError("");
    try {
      const summaries: string[] = [];
      for (const doc of documents) {
        if (doc.kind === "har") {
          const res = await ipc.sendCommand<{ imported_exchanges: number; in_scope_assets: number; out_of_scope_assets: number }>("imports.har", {
            program_id: program.id,
            filename: doc.name,
            content: doc.rawText,
          });
          summaries.push(`HAR: ${res.imported_exchanges} exchanges (${res.in_scope_assets} in-scope, ${res.out_of_scope_assets} out-of-scope assets)`);
        } else {
          const res = await ipc.sendCommand<{ imported_endpoints: number; in_scope_endpoints: number; out_of_scope_endpoints: number }>("imports.openapi", {
            program_id: program.id,
            filename: doc.name,
            content: doc.rawText,
          });
          summaries.push(`OpenAPI: ${res.imported_endpoints} endpoints (${res.in_scope_endpoints} in-scope, ${res.out_of_scope_endpoints} out-of-scope)`);
        }
      }
      setMessage(`Persisted to ${program.name} database — ${summaries.join(" · ")}. No live requests were sent.`);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to persist imported traffic to the engine database.");
    } finally {
      setSaving(false);
    }
  };

  return <div className="page-body">
    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem", gap: "1rem" }}>
      <div><h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Traffic &amp; API Explorer</h2><p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>Inspect imported HAR/OpenAPI data{program ? " for " + program.name : ""}. No live requests are sent.</p></div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
        <input ref={ref} type="file" accept=".har,.json,application/json" multiple hidden onChange={(e) => { void load(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => ref.current?.click()}><FileUp size={16} /> Import HAR / OpenAPI</button>
        {documents.length > 0 && (
          <button className="btn btn-primary" onClick={() => void persistToDatabase()} disabled={!program || saving}>
            <Database size={16} /> {saving ? "Saving…" : "Save to Workspace DB"}
          </button>
        )}
      </div>
    </div>
    {message && <div className="notice notice-info">{message}</div>}
    {error && <div className="notice notice-error">{error}</div>}
    {intelligence && <section className="card" aria-label="Local API intelligence" style={{ marginBottom: "1.25rem" }}>
      <strong>Local API intelligence — review candidates, not confirmed vulnerabilities</strong>
      <p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>Computed only from imported files. Missing security declarations do not prove an endpoint is accessible without authentication; HAR-only paths may reflect incomplete or version-mismatched specifications.</p>
      <div style={{ display: "flex", flexWrap: "wrap", gap: ".75rem", margin: ".75rem 0" }}>
        <span className="badge">{intelligence.operations.length} operations in spec</span>
        <span className="badge">{intelligence.operationsWithOptionalSecurity.length} with optional or undeclared security</span>
        <span className="badge">{intelligence.operationsWithIdParameters.length} with ID-like parameters</span>
        <span className="badge">{intelligence.shadowOperations.length} HAR paths absent from spec</span>
      </div>
      {intelligence.operationsWithOptionalSecurity.length > 0 && <div><label className="form-label">Security declaration review</label><ul>{intelligence.operationsWithOptionalSecurity.map((op) => <li key={`security-${op.method}-${op.path}`}>{redact(`${op.method} ${op.path}`)} — no mandatory security scheme is declared for every alternative in the imported specification.</li>)}</ul></div>}
      {intelligence.operationsWithIdParameters.length > 0 && <div><label className="form-label">ID-like parameter review</label><ul>{intelligence.operationsWithIdParameters.map((op) => <li key={`id-${op.method}-${op.path}`}>{redact(`${op.method} ${op.path}`)} — {op.idParameters.join(", ")}</li>)}</ul></div>}
      {intelligence.shadowOperations.length > 0 && <div><label className="form-label">HAR paths absent from imported spec</label><ul>{intelligence.shadowOperations.map((op) => <li key={`shadow-${op.method}-${op.path}`}>{redact(`${op.method} ${op.path}`)} — compare manually; this is not proof of an exposed API.</li>)}</ul></div>}
    </section>}
    {rows.length === 0 ? <div className="card empty-state"><ShieldCheck size={28} /><h3>No traffic loaded</h3><p>Import a HAR file or OpenAPI JSON document. Sample traffic is not fabricated.</p></div> : <div style={{ display: "grid", gridTemplateColumns: "minmax(0,1.2fr) minmax(0,1.8fr)", gap: "1.5rem" }}>
      <div className="table-container"><table className="data-table"><thead><tr><th>Method</th><th>URL / Path</th><th>Status</th><th>Time</th></tr></thead><tbody>{rows.map((x) => <tr key={x.id} onClick={() => setSelected(x.id)} style={{ cursor: "pointer", background: active?.id === x.id ? "var(--bg-surface)" : undefined }}><td>{x.method}</td><td style={{ fontFamily: "var(--font-mono)", fontSize: ".78rem", wordBreak: "break-all" }}>{x.url}</td><td>{x.status}</td><td>{x.duration}</td></tr>)}</tbody></table></div>
      {active && <div className="card"><strong>Imported Evidence</strong><span className="badge badge-in-scope">Secrets redacted</span><label className="form-label">Request Headers</label><pre className="code-panel">{JSON.stringify(active.headers, null, 2)}</pre><label className="form-label">Response / Operation Details</label><pre className="code-panel">{active.responseBody || "(empty)"}</pre></div>}
    </div>}
  </div>;
};
