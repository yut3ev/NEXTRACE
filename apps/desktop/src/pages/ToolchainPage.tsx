import React, { useState, useEffect } from "react";
import { Copy, ExternalLink, RefreshCw, Shield } from "lucide-react";
import { EgressStatus, ToolStatus, ipc } from "../services/ipc";

export const ToolchainPage: React.FC = () => {
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [egress, setEgress] = useState<EgressStatus | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    loadTools();
  }, []);

  const loadTools = async () => {
    const [list, egressStatus] = await Promise.all([
      ipc.sendCommand<ToolStatus[]>("tools.registry"),
      ipc.sendCommand<EgressStatus>("egress.status").catch(() => null),
    ]);
    setTools(list);
    setEgress(egressStatus);
  };

  const copyCommand = (toolId: string, cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedId(toolId);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const installCommands: Record<string, string> = {
    subfinder: "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    dnsx: "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    httpx: "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    katana: "go install -v github.com/projectdiscovery/katana/cmd/katana@latest",
    nuclei: "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    ffuf: "go install github.com/ffuf/ffuf/v2@latest",
  };

  return (
    <div className="page-body">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Toolchain & External Registry</h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Modular integrations via ToolAdapter. NEXTRACE never downloads or runs install scripts silently.
          </p>
        </div>
        <button className="btn btn-secondary" onClick={loadTools}>
          <RefreshCw size={14} /> Recheck Installed Tools
        </button>
      </div>

      {egress && (
        <div className="card" style={{ marginBottom: "1.25rem" }}>
          <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", marginBottom: "0.5rem" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Shield size={17} color="var(--accent)" />
              <h3 style={{ fontSize: "1rem", fontWeight: 600 }}>Network Egress Policy</h3>
            </div>
            <span className={`badge ${egress.active_allowed ? "badge-in-scope" : "badge-medium"}`}>
              {egress.active_allowed ? `Active enabled (${egress.enforcement})` : "Fail-closed (Passive only)"}
            </span>
          </div>
          <p style={{ fontSize: "0.82rem", color: "var(--text-secondary)", marginBottom: "0.5rem" }}>{egress.reason}</p>
          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
            Backend env: <code>NEXTRACE_EGRESS_BACKEND={egress.configured_backend}</code> · Supported: {egress.supported_backends.join(" · ")}
          </div>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "1fr", gap: "1rem" }}>
        {tools.map((tool) => {
          const isInstalled = tool.status === "installed";
          return (
            <div
              key={tool.id}
              className="card"
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 0,
                borderLeft: `4px solid ${isInstalled ? "var(--success)" : "var(--error)"}`,
              }}
            >
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <h3 style={{ fontSize: "1.05rem", fontWeight: 600 }}>{tool.title}</h3>
                  <span
                    className={`badge ${
                      isInstalled ? "badge-in-scope" : "badge-out-of-scope"
                    }`}
                  >
                    {tool.status}
                  </span>
                  <span className="badge badge-unrated">{tool.network_activity.replace(/_/g, " ")}</span>
                  {tool.execution_supported === false && (
                    <span className="badge badge-unrated">Discovery only</span>
                  )}
                  {tool.active_execution_allowed === false && (
                    <span className="badge badge-out-of-scope">Active execution blocked</span>
                  )}
                </div>
                <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)", marginTop: "0.3rem" }}>
                  Detected Version: <strong>{tool.detected_version}</strong> | Executable: <code>{tool.executable}</code>
                </div>
                {tool.execution_blocked_reason && (
                  <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "0.35rem" }}>
                    Safety gate: {tool.execution_blocked_reason}
                  </div>
                )}
                {tool.execution_supported === false && (
                  <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "0.35rem" }}>
                    Binary detection is available; a dedicated execution adapter is not implemented.
                  </div>
                )}
              </div>

              <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
                {installCommands[tool.id] && (
                  <button
                    className="btn btn-secondary"
                    style={{ fontSize: "0.75rem" }}
                    onClick={() => copyCommand(tool.id, installCommands[tool.id])}
                  >
                    <Copy size={12} /> {copiedId === tool.id ? "Copied!" : "Copy Install Command"}
                  </button>
                )}
                {tool.official_homepage && (
                  <a
                    href={tool.official_homepage}
                    target="_blank"
                    rel="noreferrer"
                    className="btn btn-secondary"
                    style={{ fontSize: "0.75rem", textDecoration: "none" }}
                  >
                    <ExternalLink size={12} /> Official Docs
                  </a>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
