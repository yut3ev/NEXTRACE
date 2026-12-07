import React, { useMemo, useRef, useState } from "react";
import { Cpu, Database, FileCode2, FileUp, ShieldAlert, ShieldCheck } from "lucide-react";
import { HARAuditResult, JSAnalysisResult, Program, TechFingerprintResult, ipc } from "../services/ipc";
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

  // Passive HAR Audit & Tech Fingerprinting
  const [harAudit, setHarAudit] = useState<HARAuditResult | null>(null);
  const [techResult, setTechResult] = useState<TechFingerprintResult | null>(null);

  // Offline JS & Source-Map Analyzer
  const jsRef = useRef<HTMLInputElement>(null);
  const [jsResult, setJsResult] = useState<JSAnalysisResult | null>(null);
  const [jsBusy, setJsBusy] = useState(false);

  // Multi-Format Importer (Burp XML, ZAP, Postman, GraphQL, Nmap XML, CSV, JSONL)
  const multiRef = useRef<HTMLInputElement>(null);
  const [multiFormat, setMultiFormat] = useState("burp_xml");
  const [multiBusy, setMultiBusy] = useState(false);
  const [multiNotice, setMultiNotice] = useState("");

  // Deep API/GraphQL Auditor & JWT Token Auditor
  const [apiAudit, setApiAudit] = useState<{
    schema_type: string;
    issue_count: number;
    high_severity_count: number;
    issues: Array<{ owasp_api: string; severity: string; title: string; target: string; detail: string }>;
  } | null>(null);
  const [jwtInput, setJwtInput] = useState("");
  const [jwtAudit, setJwtAudit] = useState<{
    tokens_found: number;
    issue_count: number;
    issues: Array<{ severity: string; title: string; detail: string }>;
  } | null>(null);

  // Offline SAST, IaC/Container & OAuth/Business-Logic Auditors
  const sastRef = useRef<HTMLInputElement>(null);
  const [sastResult, setSastResult] = useState<{ files_analyzed: number; issue_count: number; critical_high_count: number; issues: Array<{ cwe: string; severity: string; title: string; file: string; line: number }> } | null>(null);
  const iacRef = useRef<HTMLInputElement>(null);
  const [iacResult, setIacResult] = useState<{ files_analyzed: number; issue_count: number; critical_high_count: number; issues: Array<{ severity: string; title: string; detail: string }> } | null>(null);
  const [oauthAudit, setOauthAudit] = useState<{ entries_audited: number; issue_count: number; issues: Array<{ severity: string; title: string; url: string }> } | null>(null);

  // Stage 15: Web Surface (SSRF/Redirect/Cache/Desync), Cloud IAM/Terraform & CI/CD Auditors
  const [webSurfaceAudit, setWebSurfaceAudit] = useState<{ entries_analyzed: number; finding_count: number; findings: Array<{ rule_id: string; cwe: string; severity: string; title: string; url: string }> } | null>(null);
  const cloudIamRef = useRef<HTMLInputElement>(null);
  const [cloudIamResult, setCloudIamResult] = useState<{ filename: string; finding_count: number; findings: Array<{ rule_id: string; cwe: string; severity: string; title: string }> } | null>(null);
  const cicdRef = useRef<HTMLInputElement>(null);
  const [cicdResult, setCicdResult] = useState<{ filename: string; finding_count: number; findings: Array<{ rule_id: string; cwe: string; severity: string; title: string }> } | null>(null);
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

  const runHarPassiveAudit = async (createCandidates: boolean) => {
    const harDoc = documents.find((d) => d.kind === "har");
    if (!harDoc) return;
    setError("");
    try {
      const res = await ipc.sendCommand<HARAuditResult>("analysis.har_audit", {
        program_id: program?.id,
        content: harDoc.rawText,
        create_candidates: createCandidates,
      });
      setHarAudit(res);
      if (createCandidates) onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Passive HAR audit failed.");
    }
  };

  const runTechFingerprint = async () => {
    const harDoc = documents.find((d) => d.kind === "har");
    if (!harDoc) return;
    setError("");
    try {
      const res = await ipc.sendCommand<TechFingerprintResult>("analysis.tech_fingerprint", {
        program_id: program?.id,
        content: harDoc.rawText,
        persist: Boolean(program?.id),
      });
      setTechResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Technology fingerprinting failed.");
    }
  };

  const runJsAnalyzer = async (files: FileList | null) => {
    if (!files?.length) return;
    setJsBusy(true);
    setError("");
    try {
      const payloadFiles: Array<{ name: string; content: string }> = [];
      for (const f of Array.from(files).slice(0, 20)) {
        payloadFiles.push({ name: f.name, content: await f.text() });
      }
      const res = await ipc.sendCommand<JSAnalysisResult>("analysis.js_offline", {
        program_id: program?.id,
        files: payloadFiles,
        persist_assets: Boolean(program?.id),
        create_candidates: Boolean(program?.id),
      });
      setJsResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Offline JS analysis failed.");
    } finally {
      setJsBusy(false);
    }
  };

  const runMultiImport = async (files: FileList | null) => {
    if (!files?.length || !program?.id) return;
    setMultiBusy(true);
    setError("");
    setMultiNotice("");
    try {
      const file = files[0];
      const content = await file.text();
      const res = await ipc.sendCommand<{ format: string; persisted_assets: number; in_scope: number; out_of_scope: number }>("imports.multi", {
        program_id: program.id,
        format: multiFormat,
        filename: file.name,
        content,
      });
      setMultiNotice(`Imported ${file.name} (${res.format}): ${res.persisted_assets} assets persisted (${res.in_scope} in-scope, ${res.out_of_scope} out-of-scope).`);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Multi-format import failed.");
    } finally {
      setMultiBusy(false);
    }
  };

  const runApiDeepAudit = async (createCandidates: boolean) => {
    const oaDoc = documents.find((d) => d.kind === "openapi");
    if (!oaDoc) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof apiAudit>>("analysis.api_deep_audit", {
        program_id: program?.id,
        content: oaDoc.rawText,
        create_candidates: createCandidates,
      });
      setApiAudit(res);
      if (createCandidates) onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Deep API security audit failed.");
    }
  };

  const runJwtAudit = async (createCandidates: boolean) => {
    const sourceText = jwtInput.trim() || documents.find((d) => d.kind === "har")?.rawText || "";
    if (!sourceText) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof jwtAudit>>("analysis.jwt_audit", {
        program_id: program?.id,
        content: sourceText,
        create_candidates: createCandidates,
      });
      setJwtAudit(res);
      if (createCandidates) onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "JWT security audit failed.");
    }
  };

  const runOauthLogicAudit = async (createCandidates: boolean) => {
    const harDoc = documents.find((d) => d.kind === "har");
    if (!harDoc) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof oauthAudit>>("analysis.oauth_logic_audit", {
        program_id: program?.id,
        content: harDoc.rawText,
        create_candidates: createCandidates,
      });
      setOauthAudit(res);
      if (createCandidates) onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "OAuth/Business-logic audit failed.");
    }
  };

  const runSastFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    setError("");
    try {
      const payloadFiles = await Promise.all(Array.from(files).slice(0, 30).map(async (f) => ({ name: f.name, content: await f.text() })));
      const res = await ipc.sendCommand<NonNullable<typeof sastResult>>("analysis.sast_offline", {
        program_id: program?.id,
        files: payloadFiles,
        create_candidates: Boolean(program?.id),
      });
      setSastResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Offline SAST scan failed.");
    }
  };

  const runIacFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    setError("");
    try {
      const payloadFiles = await Promise.all(Array.from(files).slice(0, 20).map(async (f) => ({ name: f.name, content: await f.text() })));
      const res = await ipc.sendCommand<NonNullable<typeof iacResult>>("analysis.iac_audit", {
        program_id: program?.id,
        files: payloadFiles,
        create_candidates: Boolean(program?.id),
      });
      setIacResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Offline IaC/Container audit failed.");
    }
  };

  const runWebSurfaceAudit = async (createCandidates = false) => {
    const harDoc = documents.find((d) => d.kind === "har");
    if (!harDoc) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof webSurfaceAudit>>("analysis.web_surface_audit", {
        program_id: program?.id,
        content: harDoc.rawText,
        create_candidates: createCandidates,
      });
      setWebSurfaceAudit(res);
      if (createCandidates) onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Web surface audit failed.");
    }
  };

  const runCloudIamFile = async (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof cloudIamResult>>("analysis.cloud_iam_audit", {
        program_id: program?.id,
        filename: file.name,
        content: await file.text(),
        create_candidates: Boolean(program?.id),
      });
      setCloudIamResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cloud IAM / Terraform audit failed.");
    }
  };

  const runCicdFile = async (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    setError("");
    try {
      const res = await ipc.sendCommand<NonNullable<typeof cicdResult>>("analysis.cicd_audit", {
        program_id: program?.id,
        filename: file.name,
        content: await file.text(),
        create_candidates: Boolean(program?.id),
      });
      setCicdResult(res);
      onRefreshData?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "CI/CD supply-chain audit failed.");
    }
  };

  return <div className="page-body">
    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem", gap: "1rem" }}>
      <div><h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Traffic &amp; API Explorer</h2><p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>Inspect imported HAR/OpenAPI data{program ? " for " + program.name : ""}. No live requests are sent.</p></div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
        <input ref={ref} type="file" accept=".har,.json,application/json" multiple hidden onChange={(e) => { void load(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => ref.current?.click()}><FileUp size={16} /> Import HAR / OpenAPI</button>
        {documents.length > 0 && (
          <>
            <button className="btn btn-primary" onClick={() => void persistToDatabase()} disabled={!program || saving}>
              <Database size={16} /> {saving ? "Saving…" : "Save to Workspace DB"}
            </button>
            {documents.some((d) => d.kind === "openapi") && (
              <button className="btn btn-secondary" onClick={() => void runApiDeepAudit(false)}>
                <ShieldAlert size={15} /> Deep API Audit
              </button>
            )}
            {documents.some((d) => d.kind === "har") && (
              <>
                <button className="btn btn-secondary" onClick={() => void runHarPassiveAudit(false)}>
                  <ShieldAlert size={15} /> Passive Audit
                </button>
                <button className="btn btn-secondary" onClick={() => void runOauthLogicAudit(false)}>
                  <ShieldAlert size={15} /> OAuth &amp; Logic Audit
                </button>
                <button className="btn btn-secondary" onClick={() => void runWebSurfaceAudit(false)}>
                  <ShieldAlert size={15} /> SSRF / Cache / Redirect Audit
                </button>
                <button className="btn btn-secondary" onClick={() => void runTechFingerprint()}>
                  <Cpu size={15} /> Tech Fingerprint
                </button>
              </>
            )}
          </>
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

    {apiAudit && (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <strong>Deep OWASP API/GraphQL Audit ({apiAudit.issue_count} issues · {apiAudit.high_severity_count} high/critical)</strong>
          {program && apiAudit.issue_count > 0 && (
            <button className="btn btn-secondary" style={{ fontSize: ".78rem" }} onClick={() => void runApiDeepAudit(true)}>
              Save as Candidate Findings
            </button>
          )}
        </div>
        <div style={{ display: "grid", gap: ".45rem" }}>
          {apiAudit.issues.slice(0, 20).map((item, idx) => (
            <div key={idx} style={{ fontSize: ".8rem", borderLeft: "3px solid var(--error)", paddingLeft: ".6rem" }}>
              <span className={`badge badge-${item.severity}`}>{item.severity}</span> <span className="badge badge-unrated">{item.owasp_api}</span> <strong>{item.title}</strong> — {item.detail}
            </div>
          ))}
        </div>
      </section>
    )}

    {harAudit && (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <strong>Passive HAR Security Audit ({harAudit.issue_count} candidate issues)</strong>
          {program && harAudit.issue_count > 0 && (
            <button className="btn btn-secondary" style={{ fontSize: ".78rem" }} onClick={() => void runHarPassiveAudit(true)}>
              Save as Candidate Findings
            </button>
          )}
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>{harAudit.notice}</p>
        <div style={{ display: "grid", gap: ".4rem" }}>
          {harAudit.issues.slice(0, 20).map((item, idx) => (
            <div key={idx} style={{ fontSize: ".8rem", borderLeft: "3px solid var(--accent)", paddingLeft: ".6rem" }}>
              <span className={`badge badge-${item.severity}`}>{item.severity}</span> <strong>{item.title}</strong> — <code>{item.url}</code>
            </div>
          ))}
        </div>
      </section>
    )}

    {oauthAudit && (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <strong>OAuth 2.0 / OIDC &amp; Business-Logic Audit ({oauthAudit.issue_count} issues)</strong>
          {program && oauthAudit.issue_count > 0 && (
            <button className="btn btn-secondary" style={{ fontSize: ".78rem" }} onClick={() => void runOauthLogicAudit(true)}>
              Save as Candidate Findings
            </button>
          )}
        </div>
        <div style={{ display: "grid", gap: ".4rem" }}>
          {oauthAudit.issues.slice(0, 20).map((item, idx) => (
            <div key={idx} style={{ fontSize: ".8rem", borderLeft: "3px solid var(--error)", paddingLeft: ".6rem" }}>
              <span className={`badge badge-${item.severity}`}>{item.severity}</span> <strong>{item.title}</strong> — <code>{item.url}</code>
            </div>
          ))}
        </div>
      </section>
    )}

    {webSurfaceAudit && (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <strong>SSRF, Open Redirect, Cache Poisoning &amp; Desync Audit ({webSurfaceAudit.finding_count} findings)</strong>
          {program && webSurfaceAudit.finding_count > 0 && (
            <button className="btn btn-secondary" style={{ fontSize: ".78rem" }} onClick={() => void runWebSurfaceAudit(true)}>
              Save as Candidate Findings
            </button>
          )}
        </div>
        <div style={{ display: "grid", gap: ".4rem" }}>
          {webSurfaceAudit.findings.slice(0, 20).map((item, idx) => (
            <div key={idx} style={{ fontSize: ".8rem", borderLeft: "3px solid var(--error)", paddingLeft: ".6rem" }}>
              <span className={`badge badge-${item.severity}`}>{item.severity}</span> <span className="badge badge-unrated">{item.cwe}</span> <strong>{item.title}</strong> — <code>{item.url}</code>
            </div>
          ))}
        </div>
      </section>
    )}

    {techResult && (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <strong>Offline Technology Fingerprint ({techResult.count} detected · {techResult.persisted_assets} persisted)</strong>
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginTop: ".6rem" }}>
          {techResult.technologies.map((t, idx) => (
            <span key={idx} className="badge badge-in-scope">{t.name}{t.version ? ` ${t.version}` : ""} · {t.category}</span>
          ))}
        </div>
      </section>
    )}

    <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "1rem", marginTop: "1.25rem" }}>
      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <FileCode2 size={17} color="var(--accent)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Offline JS &amp; Source-Map Analyzer</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".7rem" }}>
          Extract hidden API routes, GraphQL operations, WebSocket URLs, source maps, and redacted secret candidates from local <code>.js</code>/<code>.map</code> files.
        </p>
        <input ref={jsRef} type="file" multiple accept=".js,.mjs,.cjs,.map,.json,.html" hidden onChange={(e) => { void runJsAnalyzer(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => jsRef.current?.click()} disabled={jsBusy}>
          <FileUp size={14} /> {jsBusy ? "Analyzing…" : "Analyze Local JS / .map Files"}
        </button>
        {jsResult && (
          <div style={{ marginTop: ".75rem", fontSize: ".78rem", display: "grid", gap: ".4rem" }}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: ".4rem" }}>
              <span className="badge badge-unrated">{jsResult.endpoints.length} routes</span>
              <span className="badge badge-unrated">{jsResult.graphql_operations.length} GraphQL ops</span>
              <span className="badge badge-unrated">{jsResult.sourcemaps.length} sourcemaps</span>
              <span className="badge badge-high">{jsResult.secret_candidates.length} secret candidates</span>
            </div>
            {jsResult.secret_candidates.length > 0 && (
              <ul>
                {jsResult.secret_candidates.slice(0, 8).map((s, i) => (
                  <li key={i}><strong>{s.kind}</strong> ({s.file}:{s.line}) — <code>{s.preview_redacted}</code></li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <Database size={17} color="var(--border-focus)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Multi-Format Importer</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".7rem" }}>
          Import Burp Suite XML, OWASP ZAP JSON, Postman Collections, GraphQL Introspection, Nmap XML, CSV, or JSONL behind ScopeGuard.
        </p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", alignItems: "center" }}>
          <select className="form-input" style={{ width: "180px" }} value={multiFormat} onChange={(e) => setMultiFormat(e.target.value)}>
            <option value="burp_xml">Burp Suite XML</option>
            <option value="zap_json">OWASP ZAP JSON</option>
            <option value="postman">Postman Collection v2.1</option>
            <option value="graphql">GraphQL Introspection</option>
            <option value="nmap_xml">Nmap XML</option>
            <option value="csv">CSV Assets</option>
            <option value="jsonl">JSONL Records</option>
          </select>
          <input ref={multiRef} type="file" hidden onChange={(e) => { void runMultiImport(e.target.files); e.currentTarget.value = ""; }} />
          <button className="btn btn-secondary" onClick={() => multiRef.current?.click()} disabled={!program || multiBusy}>
            <FileUp size={14} /> {multiBusy ? "Importing…" : "Import File"}
          </button>
        </div>
        {multiNotice && <div className="notice notice-success" style={{ marginTop: ".65rem" }}>{multiNotice}</div>}
      </div>
      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <ShieldAlert size={17} color="var(--accent)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Deep JWT &amp; Session Token Auditor</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>
          Paste a JWT (or leave blank to extract JWTs from the loaded HAR). Checks <code>alg:none</code>, <code>jku/x5u/kid</code>, expiry, and leaked sensitive payload claims offline.
        </p>
        <textarea className="form-input" rows={2} placeholder="Paste JWT or Authorization header (raw signatures are never stored)..." value={jwtInput} onChange={(e) => setJwtInput(e.target.value)} style={{ marginBottom: ".5rem" }} />
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem" }}>
          <button className="btn btn-secondary" onClick={() => void runJwtAudit(false)} disabled={!jwtInput.trim() && !documents.some((d) => d.kind === "har")}>
            Audit JWTs Offline
          </button>
          {program && (
            <button className="btn btn-secondary" onClick={() => void runJwtAudit(true)} disabled={!jwtInput.trim() && !documents.some((d) => d.kind === "har")}>
              Audit &amp; Save Findings
            </button>
          )}
        </div>
        {jwtAudit && (
          <div style={{ marginTop: ".65rem", fontSize: ".78rem", display: "grid", gap: ".35rem" }}>
            <div><strong>{jwtAudit.tokens_found} token(s)</strong> analyzed · <strong>{jwtAudit.issue_count} issue(s)</strong></div>
            {jwtAudit.issues.map((item, idx) => (
              <div key={idx} style={{ borderLeft: "3px solid var(--error)", paddingLeft: ".5rem" }}>
                <span className={`badge badge-${item.severity}`}>{item.severity}</span> <strong>{item.title}</strong>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <FileCode2 size={17} color="var(--error)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Offline SAST Code Sink Scanner</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>
          Scans local <code>.py/.js/.ts/.php/.java/.go</code> source files offline for SQLi, Command Injection, Deserialization, SSTI, DOM XSS, Path Traversal &amp; TLS bypass sinks (CWE mapped).
        </p>
        <input ref={sastRef} type="file" multiple accept=".py,.js,.ts,.tsx,.jsx,.php,.java,.go,.rb" hidden onChange={(e) => { void runSastFiles(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => sastRef.current?.click()}>
          <FileUp size={14} /> Scan Local Source Files (SAST)
        </button>
        {sastResult && (
          <div style={{ marginTop: ".65rem", fontSize: ".78rem", display: "grid", gap: ".35rem" }}>
            <div><strong>{sastResult.issue_count} sinks</strong> ({sastResult.critical_high_count} critical/high) in {sastResult.files_analyzed} file(s)</div>
            {sastResult.issues.slice(0, 8).map((item, idx) => (
              <div key={idx} style={{ borderLeft: "3px solid var(--error)", paddingLeft: ".5rem" }}>
                <span className={`badge badge-${item.severity}`}>{item.severity}</span> <span className="badge badge-unrated">{item.cwe}</span> <strong>{item.title}</strong>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <Database size={17} color="var(--warning)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Container &amp; Kubernetes IaC Auditor</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>
          Audits local <code>Dockerfile</code>, <code>docker-compose.yml</code>, and Kubernetes manifests offline for container escapes (<code>docker.sock</code>, <code>privileged</code>), root users, and baked secrets.
        </p>
        <input ref={iacRef} type="file" multiple hidden onChange={(e) => { void runIacFiles(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => iacRef.current?.click()}>
          <FileUp size={14} /> Audit Dockerfile / K8s / Compose
        </button>
        {iacResult && (
          <div style={{ marginTop: ".65rem", fontSize: ".78rem", display: "grid", gap: ".35rem" }}>
            <div><strong>{iacResult.issue_count} issues</strong> ({iacResult.critical_high_count} critical/high) in {iacResult.files_analyzed} file(s)</div>
            {iacResult.issues.slice(0, 8).map((item, idx) => (
              <div key={idx} style={{ borderLeft: "3px solid var(--warning)", paddingLeft: ".5rem" }}>
                <span className={`badge badge-${item.severity}`}>{item.severity}</span> <strong>{item.title}</strong>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <ShieldAlert size={17} color="var(--error)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>Cloud IAM &amp; Terraform Auditor</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>
          Audits AWS IAM policy JSON, S3/GCS policies, and Terraform <code>.tf</code> files offline for wildcard admin, privilege escalation, public buckets, IMDSv1, and exposed DB ports.
        </p>
        <input ref={cloudIamRef} type="file" accept=".json,.tf,.hcl" hidden onChange={(e) => { void runCloudIamFile(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => cloudIamRef.current?.click()}>
          <FileUp size={14} /> Audit IAM JSON / Terraform
        </button>
        {cloudIamResult && (
          <div style={{ marginTop: ".65rem", fontSize: ".78rem", display: "grid", gap: ".35rem" }}>
            <div><strong>{cloudIamResult.finding_count} finding(s)</strong> in <code>{cloudIamResult.filename}</code></div>
            {cloudIamResult.findings.slice(0, 8).map((item, idx) => (
              <div key={idx} style={{ borderLeft: "3px solid var(--error)", paddingLeft: ".5rem" }}>
                <span className={`badge badge-${item.severity}`}>{item.severity}</span> <span className="badge badge-unrated">{item.cwe}</span> <strong>{item.title}</strong>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <FileCode2 size={17} color="var(--accent)" />
          <h3 style={{ fontSize: ".98rem", fontWeight: 600 }}>CI/CD &amp; Supply-Chain Auditor</h3>
        </div>
        <p style={{ fontSize: ".8rem", color: "var(--text-secondary)", marginBottom: ".6rem" }}>
          Audits GitHub Actions workflows, GitLab CI YAML, and <code>package.json</code> offline for Pwn Requests, expression injection, unpinned actions, <code>write-all</code> tokens, and install hooks.
        </p>
        <input ref={cicdRef} type="file" accept=".yml,.yaml,.json" hidden onChange={(e) => { void runCicdFile(e.target.files); e.currentTarget.value = ""; }} />
        <button className="btn btn-secondary" onClick={() => cicdRef.current?.click()}>
          <FileUp size={14} /> Audit Workflow / package.json
        </button>
        {cicdResult && (
          <div style={{ marginTop: ".65rem", fontSize: ".78rem", display: "grid", gap: ".35rem" }}>
            <div><strong>{cicdResult.finding_count} finding(s)</strong> in <code>{cicdResult.filename}</code></div>
            {cicdResult.findings.slice(0, 8).map((item, idx) => (
              <div key={idx} style={{ borderLeft: "3px solid var(--accent)", paddingLeft: ".5rem" }}>
                <span className={`badge badge-${item.severity}`}>{item.severity}</span> <span className="badge badge-unrated">{item.cwe}</span> <strong>{item.title}</strong>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  </div>;
};
