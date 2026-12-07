import React, { useEffect, useState } from "react";
import { CheckCircle2, Database, Key, Lock, RefreshCw, ShieldAlert, Sparkles, Trash2 } from "lucide-react";
import { AIAnalysisOutput, AIConsentPreview, AIStatus, DatabaseBackupResult, Program, StorageStatus, ipc } from "../services/ipc";

interface SettingsPageProps {
  program?: Program;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({ program }) => {
  const [backup, setBackup] = useState<DatabaseBackupResult | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);

  const [storageStatus, setStorageStatus] = useState<StorageStatus | null>(null);
  const [aiStatus, setAiStatus] = useState<AIStatus | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [modelId, setModelId] = useState("gemini-2.5-flash");
  const [offlineMode, setOfflineMode] = useState(true);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiNotice, setAiNotice] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  // Consent-gated analyst preview & run
  const [analysisType, setAnalysisType] = useState("target_overview");
  const [userNotes, setUserNotes] = useState("");
  const [preview, setPreview] = useState<AIConsentPreview | null>(null);
  const [consentChecked, setConsentChecked] = useState(false);
  const [analysisOutput, setAnalysisOutput] = useState<AIAnalysisOutput | null>(null);

  const loadStatuses = async () => {
    try {
      const [ai, storage] = await Promise.all([
        ipc.sendCommand<AIStatus>("ai.status"),
        ipc.sendCommand<StorageStatus>("storage.status"),
      ]);
      setAiStatus(ai);
      setModelId(ai.model_id || "gemini-2.5-flash");
      setOfflineMode(ai.offline_mode);
      setStorageStatus(storage);
    } catch {
      // Browser preview fallback handled by ipc.ts
    }
  };

  useEffect(() => {
    void loadStatuses();
  }, []);

  const saveAiConfig = async (clearKey = false) => {
    setAiBusy(true);
    setAiError(null);
    setAiNotice(null);
    try {
      const updated = await ipc.sendCommand<AIStatus>("ai.configure", {
        ...(clearKey ? { clear_key: true } : apiKeyInput.trim() ? { api_key: apiKeyInput.trim() } : {}),
        model_id: modelId,
        offline_mode: clearKey ? true : offlineMode,
      });
      setAiStatus(updated);
      setApiKeyInput("");
      setOfflineMode(updated.offline_mode);
      setAiNotice(
        clearKey
          ? "Gemini API key removed from local SecretStore."
          : `Gemini configuration saved (key storage: ${updated.key_storage}, offline mode: ${updated.offline_mode ? "on" : "off"}).`,
      );
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "Failed to update Gemini configuration.");
    } finally {
      setAiBusy(false);
    }
  };

  const testAiConnection = async () => {
    setAiBusy(true);
    setAiError(null);
    setAiNotice(null);
    try {
      const res = await ipc.sendCommand<{ ok: boolean; message: string }>("ai.test_connection");
      if (res.ok) setAiNotice(res.message);
      else setAiError(res.message);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "Connection test failed.");
    } finally {
      setAiBusy(false);
    }
  };

  const buildPreview = async () => {
    if (!program?.id) return;
    setAiBusy(true);
    setAiError(null);
    setPreview(null);
    setConsentChecked(false);
    setAnalysisOutput(null);
    try {
      const res = await ipc.sendCommand<AIConsentPreview>("ai.preview", {
        program_id: program.id,
        analysis_type: analysisType,
        user_notes: userNotes.trim() || undefined,
      });
      setPreview(res);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "Unable to build redacted AI preview.");
    } finally {
      setAiBusy(false);
    }
  };

  const runAnalysis = async () => {
    if (!program?.id || !consentChecked) return;
    setAiBusy(true);
    setAiError(null);
    try {
      const res = await ipc.sendCommand<AIAnalysisOutput>("ai.analyze", {
        program_id: program.id,
        analysis_type: analysisType,
        user_notes: userNotes.trim() || undefined,
        consent_granted: true,
      });
      setAnalysisOutput(res);
      setAiNotice("Structured analysis completed with evidence citation validation.");
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "AI analysis request failed.");
    } finally {
      setAiBusy(false);
    }
  };

  const createBackup = async () => {
    if (backupBusy) return;
    setBackupBusy(true);
    setBackupError(null);
    setBackup(null);
    try {
      const result = await ipc.sendCommand<DatabaseBackupResult>("database.backup");
      setBackup(result);
    } catch (error) {
      setBackupError(error instanceof Error ? error.message : "Database backup failed.");
    } finally {
      setBackupBusy(false);
    }
  };

  const engineConnected = ipc.isEngineConnectedMode();

  return (
    <div className="page-body">
      <div style={{ marginBottom: "1.5rem" }}>
        <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Settings &amp; Integrations</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>
          Manage optional BYOK Gemini Analyst credentials, consent-gated analysis, storage encryption status, and verified backups.
        </p>
      </div>

      {/* Gemini BYOK Configuration */}
      <div className="card">
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: ".5rem", marginBottom: ".75rem" }}>
          <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
            <Key size={18} color="var(--accent)" />
            <h3>Gemini Analyst (Optional BYOK)</h3>
          </div>
          <span className={`badge ${aiStatus?.configured && !aiStatus.offline_mode ? "badge-in-scope" : "badge-unrated"}`}>
            {!engineConnected
              ? "Browser preview — engine required"
              : aiStatus?.configured
              ? aiStatus.offline_mode
                ? "Key stored · Offline mode"
                : `Active (${aiStatus.key_storage})`
              : "Offline / No-AI mode"}
          </span>
        </div>

        <p style={{ fontSize: ".85rem", color: "var(--text-secondary)", lineHeight: 1.6, marginBottom: ".9rem" }}>
          Keys are stored exclusively in the engine <code>SecretStore</code> (OS Keyring or Fernet-encrypted vault), never in SQLite or logs. All prompts are redacted and require explicit per-request consent.
        </p>

        {!engineConnected && (
          <div className="notice notice-warning" style={{ marginBottom: ".9rem" }}>
            <ShieldAlert size={16} /> Secret storage requires the local Python engine (Local Full Mode or Tauri desktop app).
          </div>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: ".75rem" }}>
          <div>
            <label className="form-label" htmlFor="gemini-key">Gemini API Key (leave blank to keep existing)</label>
            <input
              id="gemini-key"
              type="password"
              className="form-input"
              placeholder={aiStatus?.configured ? "•••••••• (stored securely)" : "AIza..."}
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              disabled={!engineConnected || aiBusy}
              autoComplete="off"
            />
          </div>
          <div>
            <label className="form-label" htmlFor="gemini-model">Model ID</label>
            <select
              id="gemini-model"
              className="form-input"
              value={modelId}
              onChange={(e) => setModelId(e.target.value)}
              disabled={!engineConnected || aiBusy}
            >
              <option value="gemini-2.5-flash">gemini-2.5-flash</option>
              <option value="gemini-2.5-pro">gemini-2.5-pro</option>
              <option value="gemini-2.0-flash">gemini-2.0-flash</option>
            </select>
          </div>
        </div>

        <label style={{ display: "flex", alignItems: "center", gap: ".45rem", fontSize: ".85rem", marginTop: ".8rem", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={offlineMode}
            onChange={(e) => setOfflineMode(e.target.checked)}
            disabled={!engineConnected || aiBusy}
          />
          Keep Offline / No-AI mode active (blocks all outbound Gemini requests)
        </label>

        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginTop: "1rem" }}>
          <button className="btn btn-primary" onClick={() => void saveAiConfig(false)} disabled={!engineConnected || aiBusy}>
            Save Gemini Settings
          </button>
          <button className="btn btn-secondary" onClick={() => void testAiConnection()} disabled={!engineConnected || aiBusy || !aiStatus?.configured}>
            Test Connection
          </button>
          {aiStatus?.configured && (
            <button className="btn btn-danger" onClick={() => void saveAiConfig(true)} disabled={!engineConnected || aiBusy}>
              <Trash2 size={14} /> Clear Stored Key
            </button>
          )}
        </div>

        {aiError && <div className="notice notice-error" role="alert" style={{ marginTop: ".85rem" }}>{aiError}</div>}
        {aiNotice && <div className="notice notice-success" role="status" style={{ marginTop: ".85rem" }}>{aiNotice}</div>}

        {/* Consent-Gated Analyst Runner */}
        {engineConnected && (
          <div style={{ marginTop: "1.25rem", paddingTop: "1rem", borderTop: "1px solid var(--border)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".6rem" }}>
              <Sparkles size={16} color="var(--accent)" />
              <h4 style={{ fontSize: ".95rem", fontWeight: 600 }}>Consent-Gated Analyst Preview {program ? `— ${program.name}` : ""}</h4>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: ".6rem" }}>
              <select className="form-input" value={analysisType} onChange={(e) => setAnalysisType(e.target.value)} disabled={!program || aiBusy}>
                <option value="target_overview">Target Overview</option>
                <option value="finding_explanation">Finding Explanation</option>
                <option value="correlation">Evidence Correlation</option>
                <option value="next_test_plan">Next-Test Plan</option>
                <option value="report_draft">Report Draft</option>
              </select>
              <input
                type="text"
                className="form-input"
                placeholder="Optional analyst focus notes..."
                value={userNotes}
                onChange={(e) => setUserNotes(e.target.value)}
                disabled={!program || aiBusy}
              />
            </div>
            <button className="btn btn-secondary" style={{ marginTop: ".7rem" }} onClick={() => void buildPreview()} disabled={!program || aiBusy}>
              Preview Redacted Context
            </button>

            {preview && (
              <div style={{ marginTop: ".85rem", padding: ".85rem", background: "var(--bg-primary)", borderRadius: "var(--radius-md)", border: "1px solid var(--border)" }}>
                <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginBottom: ".5rem" }}>
                  <span className="badge badge-in-scope">Redacted payload</span>
                  <span className="badge badge-unrated">~{preview.estimated_tokens} tokens</span>
                  <span className="badge badge-unrated">{preview.available_evidence_ids.length} evidence IDs</span>
                </div>
                <pre className="code-panel" style={{ maxHeight: "160px" }}>{preview.target_summary}</pre>
                <label style={{ display: "flex", alignItems: "center", gap: ".45rem", fontSize: ".8rem", margin: ".6rem 0", cursor: "pointer" }}>
                  <input type="checkbox" checked={consentChecked} onChange={(e) => setConsentChecked(e.target.checked)} />
                  I reviewed this redacted context and consent to sending it to Gemini ({modelId}).
                </label>
                <button
                  className="btn btn-primary"
                  onClick={() => void runAnalysis()}
                  disabled={!consentChecked || aiBusy || offlineMode || !aiStatus?.configured}
                >
                  {aiBusy ? "Analyzing…" : "Run Consent-Gated Analysis"}
                </button>
              </div>
            )}

            {analysisOutput && (
              <div style={{ marginTop: ".85rem", padding: ".85rem", background: "var(--bg-surface)", borderRadius: "var(--radius-md)", border: "1px solid var(--border)" }}>
                <strong>Summary</strong>
                <p style={{ fontSize: ".85rem", color: "var(--text-secondary)", marginTop: ".3rem" }}>{analysisOutput.summary}</p>
                {analysisOutput.hypotheses.length > 0 && (
                  <div style={{ marginTop: ".6rem" }}>
                    <label className="form-label">Hypotheses (Evidence-Validated)</label>
                    <ul>
                      {analysisOutput.hypotheses.map((h, idx) => (
                        <li key={idx} style={{ fontSize: ".8rem", marginBottom: ".25rem" }}>
                          {h.claim} <span className="badge badge-unrated">{h.confidence}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Local Storage, Encryption & Backups */}
      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".75rem" }}>
          <Database size={18} color="var(--border-focus)" />
          <h3>Local Storage, Encryption &amp; Backups</h3>
        </div>
        {storageStatus && (
          <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginBottom: ".75rem" }}>
            <span className={`badge ${storageStatus.encrypted ? "badge-in-scope" : "badge-medium"}`}>
              <Lock size={11} /> {storageStatus.encrypted ? "SQLCipher Encrypted" : "SQLite Plaintext (Default)"}
            </span>
            <span className="badge badge-unrated">
              SQLCipher Driver: {storageStatus.sqlcipher_available ? "Installed" : "Optional extra"}
            </span>
            <span className="badge badge-unrated">
              OS Keyring: {storageStatus.keyring_available ? "Available" : "Local encrypted vault"}
            </span>
          </div>
        )}
        {storageStatus?.db_path && (
          <p style={{ fontSize: ".75rem", fontFamily: "var(--font-mono)", color: "var(--text-muted)", overflowWrap: "anywhere", marginBottom: ".6rem" }}>
            Database: {storageStatus.db_path}
          </p>
        )}
        <p style={{ fontSize: ".85rem", color: "var(--text-secondary)", lineHeight: 1.6 }}>
          Create a consistent database backup in the engine-managed backups directory. Existing backups are never overwritten; encrypted databases remain encrypted. To enable SQLCipher encryption at rest, install <code>pip install -e ".[encrypted-storage,os-keyring]"</code> inside <code>engine/</code> and launch with <code>--encrypted-db</code>.
        </p>
        <button className="btn btn-primary" onClick={createBackup} disabled={backupBusy} style={{ marginTop: "1rem" }}>
          <RefreshCw size={14} /> {backupBusy ? "Creating verified backup…" : "Create Database Backup"}
        </button>
        {backupError && <div className="notice notice-error" role="alert" style={{ marginTop: ".9rem" }}>{backupError}</div>}
        {backup && (
          <div className="notice notice-success" role="status" style={{ marginTop: ".9rem" }}>
            <CheckCircle2 size={16} />
            <div style={{ minWidth: 0 }}>
              <strong>Backup verified successfully</strong>
              <div style={{ marginTop: ".25rem", overflowWrap: "anywhere" }}>{backup.path}</div>
              <div style={{ marginTop: ".25rem" }}>
                {(backup.size_bytes / 1024).toFixed(1)} KiB · {backup.encrypted ? "SQLCipher encrypted" : "SQLite"} · Integrity: {backup.integrity}
              </div>
            </div>
          </div>
        )}
        {!engineConnected && (
          <p style={{ fontSize: ".75rem", color: "var(--text-muted)", marginTop: ".75rem" }}>
            Browser preview cannot create local database backups. Run Local Full Mode or the Tauri desktop app to use this command.
          </p>
        )}
      </div>
    </div>
  );
};
