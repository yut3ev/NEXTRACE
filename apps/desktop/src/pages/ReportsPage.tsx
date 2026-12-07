import React, { useMemo, useState } from "react";
import { Download } from "lucide-react";
import { Asset, Finding, GeneratedReport, Program, ipc } from "../services/ipc";

interface ReportsPageProps {
  program?: Program;
  findings: Finding[];
  assets: Asset[];
}

const safe = (v: unknown): string =>
  String(v ?? "")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(/([?&](?:access_token|refresh_token|token|api[_-]?key|password|secret|client_secret|session(?:id)?|auth)=)[^&#\s]*/gi, "$1[REDACTED]")
    .replace(/(https?:\/\/)[^/@\s]+@/gi, "$1[REDACTED]@")
    .replace(/((?:api[_-]?key|token|password|secret|cookie|session(?:id)?|authorization)\s*[:=]\s*)[^\s,;&]+/gi, "$1[REDACTED]");

const scrub = (v: any): any =>
  Array.isArray(v)
    ? v.map(scrub)
    : v && typeof v === "object"
    ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, /(authorization|cookie|token|secret|password|api.?key)/i.test(k) ? "[REDACTED]" : scrub(x)]))
    : typeof v === "string"
    ? safe(v)
    : v;

const cell = (v: unknown) => {
  const s = safe(v);
  return '"' + (/^[\u0000-\u0020]*[=+\-@]/.test(s) ? "'" + s : s).replace(/"/g, '""') + '"';
};

export const ReportsPage: React.FC<ReportsPageProps> = ({ program, findings, assets }) => {
  const [format, setFormat] = useState<"markdown" | "html" | "json" | "csv" | "sarif">("markdown");
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const verified = findings.filter((f) => f.status === "verified");
  const exportFindings = verifiedOnly ? verified : findings;

  const previewData = useMemo(() => {
    const title = program?.name || "Untitled Assessment";
    if (format === "json") {
      return JSON.stringify(
        {
          metadata: { platform: "NEXTRACE", generated_at: new Date().toISOString() },
          program: scrub(program || null),
          assets: scrub(assets),
          findings: scrub(exportFindings),
        },
        null,
        2,
      );
    }
    if (format === "sarif") {
      return JSON.stringify(
        {
          $schema: "https://json.schemastore.org/sarif-2.1.0.json",
          version: "2.1.0",
          runs: [
            {
              tool: {
                driver: {
                  name: "NEXTRACE",
                  informationUri: "https://github.com/yut3ev/NEXTRACE",
                  rules: exportFindings.map((f) => ({
                    id: "nextrace/" + f.category,
                    name: f.category,
                    shortDescription: { text: f.category },
                  })),
                },
              },
              results: exportFindings.map((f) => ({
                ruleId: "nextrace/" + f.category,
                level: f.severity === "high" || f.severity === "critical" ? "error" : f.severity === "medium" ? "warning" : "note",
                message: { text: safe(f.title) },
                properties: { nextrace_status: f.status, nextrace_confidence: f.confidence, evidence_ids: f.evidence_ids },
                locations: f.asset_id ? [{ physicalLocation: { artifactLocation: { uri: f.asset_id } } }] : undefined,
              })),
            },
          ],
        },
        null,
        2,
      );
    }
    if (format === "csv") {
      return [
        ["ID", "Title", "Category", "Severity", "Confidence", "Status", "Impact"].map(cell).join(","),
        ...exportFindings.map((f) => [f.id, f.title, f.category, f.severity, f.confidence, f.status, f.impact].map(cell).join(",")),
      ].join("\r\n");
    }
    const md =
      "# Security Assessment Report: " +
      safe(title) +
      "\n\nGenerated: " +
      new Date().toISOString() +
      "\n\n- Assets recorded: " +
      assets.length +
      "\n- Findings recorded: " +
      exportFindings.length +
      "\n- Verified findings: " +
      verified.length +
      "\n\n" +
      (exportFindings.length
        ? exportFindings
            .map(
              (f, i) =>
                "## " +
                (i + 1) +
                ". " +
                safe(f.title) +
                "\n- Severity: " +
                f.severity +
                "\n- Confidence: " +
                f.confidence +
                "\n- Status: " +
                f.status +
                "\n\n" +
                safe(f.impact || "Impact not documented."),
            )
            .join("\n\n")
        : "No findings are recorded.") +
      "\n\nThis report contains only workspace data and does not assert that unrecorded tests were performed.";
    return format === "markdown"
      ? md
      : "<!doctype html><html><head><meta charset='utf-8'><title>" +
          safe(title) +
          "</title></head><body><pre>" +
          md.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;") +
          "</pre></body></html>";
  }, [format, program, assets, exportFindings, verified.length]);

  const triggerDownload = (content: string, mime: string, filename: string) => {
    const url = URL.createObjectURL(new Blob([content], { type: mime }));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const exportFile = async () => {
    setError("");
    setMessage("");
    if (ipc.isEngineConnectedMode() && program?.id) {
      setBusy(true);
      try {
        const generated = await ipc.sendCommand<GeneratedReport>("reports.generate", {
          program_id: program.id,
          format,
          verified_only: verifiedOnly,
        });
        triggerDownload(generated.content, generated.mime_type, generated.filename);
        setMessage(
          `Engine report generated (${generated.format.toUpperCase()}): ${generated.counts.findings} findings, ${generated.counts.assets} assets, ${generated.counts.evidence} evidence records. Review before sharing.`,
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : "Engine report generation failed.");
      } finally {
        setBusy(false);
      }
      return;
    }

    const ext = format === "markdown" ? "md" : format;
    const mime = format === "html" ? "text/html" : format === "json" || format === "sarif" ? "application/json" : format === "csv" ? "text/csv" : "text/markdown";
    const filename = "NEXTRACE_Report_" + (program?.name || "Assessment").replace(/[^a-z0-9_-]+/gi, "_") + "." + ext;
    triggerDownload(previewData, mime, filename);
    setMessage("Report generated from current workspace records. Review before sharing.");
  };

  return (
    <div className="page-body">
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "1.5rem", gap: "1rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Assessment Reporting</h2>
          <p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>
            Export current records using the authoritative engine ReportGenerator (redacted, taxonomy-enriched). No test activity or findings are invented.
          </p>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: ".5rem", maxWidth: "100%" }}>
          <label style={{ display: "flex", alignItems: "center", gap: ".35rem", fontSize: ".8rem", color: "var(--text-secondary)", cursor: "pointer" }}>
            <input type="checkbox" checked={verifiedOnly} onChange={(e) => setVerifiedOnly(e.target.checked)} />
            Verified only
          </label>
          <select
            className="form-input"
            value={format}
            onChange={(e) => setFormat(e.target.value as typeof format)}
            style={{ width: 160, maxWidth: "100%", flex: "1 1 150px" }}
          >
            <option value="markdown">Markdown (.md)</option>
            <option value="html">Offline HTML (.html)</option>
            <option value="json">JSON (.json)</option>
            <option value="csv">CSV (.csv)</option>
            <option value="sarif">SARIF 2.1.0 (.sarif)</option>
          </select>
          <button className="btn btn-primary" onClick={() => void exportFile()} disabled={busy}>
            <Download size={16} /> {busy ? "Generating…" : "Export Report"}
          </button>
        </div>
      </div>

      {error && <div className="notice notice-error" role="alert">{error}</div>}
      {message && <div className="notice notice-success" role="status">{message}</div>}

      <div className="card">
        <h3>Security Assessment Report: {program?.name || "No program selected"}</h3>
        <p style={{ color: "var(--text-muted)", fontSize: ".8rem", margin: ".5rem 0 1rem" }}>
          {ipc.isEngineConnectedMode() ? "Engine ReportGenerator connected · NEXTRACE" : "Browser preview export · NEXTRACE"}
        </p>
        <div className="metric-strip">
          <div>
            <strong>{assets.length}</strong>
            <span>Assets</span>
          </div>
          <div>
            <strong>{exportFindings.length}</strong>
            <span>{verifiedOnly ? "Selected (Verified)" : "Findings"}</span>
          </div>
          <div>
            <strong>{verified.length}</strong>
            <span>Verified</span>
          </div>
        </div>
        <h4>Verified vulnerabilities</h4>
        {verified.length === 0 ? (
          <p style={{ color: "var(--text-muted)" }}>No verified findings are currently recorded.</p>
        ) : (
          verified.map((f) => (
            <div key={f.id} className="finding-preview">
              <strong>{f.title}</strong>
              <span className={"badge badge-" + f.severity}>{f.severity}</span>
              <p>{f.impact || "Impact not documented."}</p>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
