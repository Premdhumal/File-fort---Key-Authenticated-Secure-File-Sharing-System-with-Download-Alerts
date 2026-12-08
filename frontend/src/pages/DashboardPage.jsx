import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Ban,
  Check,
  Copy,
  Download,
  FileLock2,
  History,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import { apiFetch, downloadOfflineVault, formatBytes, formatDateTimeIST } from "../api/client";
import FileHistoryDrawer from "../components/FileHistoryDrawer";
import FileUploadModal from "../components/FileUploadModal";
import SecretKeyModal from "../components/SecretKeyModal";

const FILTERS = ["all", "active", "offline", "downloaded", "expired", "locked", "revoked"];

export default function DashboardPage() {
  const [files, setFiles] = useState([]);
  const [pendingApprovals, setPendingApprovals] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("all");
  const [showUpload, setShowUpload] = useState(false);
  const [latestUpload, setLatestUpload] = useState(null);
  const [selectedFileId, setSelectedFileId] = useState(null);
  const [historyRefreshKey, setHistoryRefreshKey] = useState(0);
  const [copiedId, setCopiedId] = useState(null);

  const loadApprovals = useCallback(async () => {
    try {
      const pending = await apiFetch("/api/files/approvals/pending");
      setPendingApprovals(pending);
    } catch {
      // Non-blocking background poll
    }
  }, []);

  const loadFiles = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [data, pending] = await Promise.all([
        apiFetch("/api/files"),
        apiFetch("/api/files/approvals/pending").catch(() => []),
      ]);
      setFiles(data);
      setPendingApprovals(pending);
    } catch (err) {
      setError(err.message || "Failed to load uploaded files.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadFiles();
  }, [loadFiles]);

  useEffect(() => {
    const timer = setInterval(loadApprovals, 5000);
    return () => clearInterval(timer);
  }, [loadApprovals]);

  const handleApprovalDecision = async (approvalId, decision) => {
    try {
      await apiFetch(`/api/files/approvals/${approvalId}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      await loadFiles();
    } catch (err) {
      setError(err.message || "Failed to submit approval decision.");
    }
  };

  const stats = useMemo(() => {
    const active = files.filter((f) => f.status === "active").length;
    const locked = files.filter((f) => f.status === "locked").length;
    const totalDownloads = files.reduce((acc, f) => acc + f.download_count, 0);
    return { total: files.length, active, locked, totalDownloads };
  }, [files]);

  const filteredFiles = useMemo(() => {
    if (filter === "all") return files;
    return files.filter((f) => f.status === filter);
  }, [files, filter]);

  const handleUploaded = (result) => {
    setShowUpload(false);
    setLatestUpload(result);
    loadFiles();
  };

  const handleRevoke = async (fileId) => {
    try {
      await apiFetch(`/api/files/${fileId}/revoke`, { method: "POST" });
      await loadFiles();
      if (selectedFileId === fileId) {
        setHistoryRefreshKey((k) => k + 1);
      }
    } catch (err) {
      setError(err.message || "Failed to revoke link.");
    }
  };

  const handleDelete = async (fileId) => {
    if (!window.confirm("Permanently delete this encrypted file? This cannot be undone.")) {
      return;
    }
    try {
      await apiFetch(`/api/files/${fileId}`, { method: "DELETE" });
      if (selectedFileId === fileId) {
        setSelectedFileId(null);
      }
      await loadFiles();
    } catch (err) {
      setError(err.message || "Failed to delete file.");
    }
  };

  const copyShareUrl = async (file) => {
    const url = `${window.location.origin}/share/${file.download_token}`;
    await navigator.clipboard.writeText(url).catch(() => {});
    setCopiedId(file.id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <main className="container" style={{ paddingBottom: 48 }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: "1.65rem", fontWeight: 700 }}>Encrypted Files Dashboard</h1>
          <p style={{ color: "var(--text-muted)", fontSize: "0.9rem" }}>
            Files are encrypted at rest with AES-256-GCM. Secret keys are never stored.
          </p>
        </div>

        <div style={{ display: "flex", gap: 10 }}>
          <button type="button" className="btn btn-secondary" onClick={loadFiles} disabled={loading}>
            <RefreshCw size={16} />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setShowUpload(true)}>
            <Plus size={16} />
            Upload & Encrypt File
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {pendingApprovals.length > 0 && (
        <div className="card" style={{ padding: 18, marginBottom: 20, borderColor: "rgba(245, 158, 11, 0.5)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <ShieldAlert size={18} color="#fbbf24" />
            <h2 style={{ fontSize: "1rem", fontWeight: 700 }}>
              Pending Download Approvals ({pendingApprovals.length})
            </h2>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {pendingApprovals.map((req) => (
              <div
                key={req.id}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 12,
                  padding: "10px 12px",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border)",
                  borderRadius: 9,
                }}
              >
                <div>
                  <div style={{ fontWeight: 600 }}>{req.original_filename}</div>
                  <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
                    IP: <span className="mono">{req.ip_address}</span> • {req.browser_device} •{" "}
                    {formatDateTimeIST(req.created_at)}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => handleApprovalDecision(req.id, "allow")}
                  >
                    <ShieldCheck size={14} />
                    Allow
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => handleApprovalDecision(req.id, "deny")}
                  >
                    <XCircle size={14} />
                    Not Allow
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="stats-grid">
        <div className="card stat-card">
          <div className="stat-label">Total Shared Files</div>
          <div className="stat-value">{stats.total}</div>
        </div>
        <div className="card stat-card">
          <div className="stat-label">Active Links</div>
          <div className="stat-value" style={{ color: "#34d399" }}>{stats.active}</div>
        </div>
        <div className="card stat-card">
          <div className="stat-label">Total Downloads</div>
          <div className="stat-value" style={{ color: "#38bdf8" }}>{stats.totalDownloads}</div>
        </div>
        <div className="card stat-card">
          <div className="stat-label">Locked (Alerts)</div>
          <div className="stat-value" style={{ color: stats.locked > 0 ? "#f87171" : "var(--text)" }}>
            {stats.locked}
          </div>
        </div>
      </div>

      <div className="filter-bar">
        {FILTERS.map((status) => (
          <button
            key={status}
            type="button"
            className={`filter-tab ${filter === status ? "active" : ""}`}
            onClick={() => setFilter(status)}
          >
            {status.charAt(0).toUpperCase() + status.slice(1)}
          </button>
        ))}
      </div>

      <div className="card">
        {loading ? (
          <div style={{ padding: 36, textAlign: "center", color: "var(--text-muted)" }}>
            Loading encrypted files...
          </div>
        ) : filteredFiles.length === 0 ? (
          <div style={{ padding: 42, textAlign: "center" }}>
            <FileLock2 size={36} color="#64748b" style={{ marginBottom: 10 }} />
            <div style={{ fontWeight: 600, marginBottom: 4 }}>No files in this view</div>
            <p style={{ color: "var(--text-muted)", fontSize: "0.88rem", marginBottom: 16 }}>
              Upload a file to generate a unique encrypted link and one-time secret key.
            </p>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowUpload(true)}>
              <Plus size={15} />
              Upload First File
            </button>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Status</th>
                  <th>Downloads</th>
                  <th>Failed Attempts</th>
                  <th>Expires (IST)</th>
                  <th style={{ textAlign: "right" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredFiles.map((file) => (
                  <tr key={file.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{file.original_filename}</div>
                      <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                        {formatBytes(file.file_size)}
                        {file.one_time && (
                          <span className="badge badge-neutral" style={{ marginLeft: 8 }}>
                            One-Time
                          </span>
                        )}
                        {file.verification_mode === "otp" && (
                          <span className="badge badge-neutral" style={{ marginLeft: 8 }}>
                            Email OTP
                          </span>
                        )}
                        {file.verification_mode === "owner_approval" && (
                          <span className="badge badge-neutral" style={{ marginLeft: 8 }}>
                            Allow / Deny
                          </span>
                        )}
                        {file.verification_mode === "offline_vault" && (
                          <span className="badge badge-offline" style={{ marginLeft: 8 }}>
                            Offline Vault + OTP
                          </span>
                        )}
                        {file.recipient_email && (
                          <span style={{ marginLeft: 8 }}>To: {file.recipient_email}</span>
                        )}
                      </div>
                    </td>
                    <td>
                      <span className={`badge badge-${file.status}`}>{file.status}</span>
                    </td>
                    <td>{file.download_count}</td>
                    <td>
                      <span style={{ color: file.failed_attempts > 0 ? "#fbbf24" : "var(--text-muted)" }}>
                        {file.failed_attempts} / 5
                      </span>
                    </td>
                    <td style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                      {formatDateTimeIST(file.expires_at)}
                    </td>
                    <td>
                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                        {file.verification_mode === "offline_vault" ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() =>
                              downloadOfflineVault(file.id, `${file.original_filename}.vault.html`).catch((e) =>
                                setError(e.message || "Failed to download offline vault.")
                              )
                            }
                            title="Download .vault.html file"
                          >
                            <Download size={14} />
                            .vault.html
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => copyShareUrl(file)}
                            title="Copy share link"
                          >
                            {copiedId === file.id ? <Check size={14} /> : <Copy size={14} />}
                            {copiedId === file.id ? "Copied" : "Link"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => setSelectedFileId(file.id)}
                          title="View audit history"
                        >
                          <History size={14} />
                          History
                        </button>
                        {file.status === "active" && file.verification_mode !== "offline_vault" && (
                          <button
                            type="button"
                            className="btn btn-warning btn-sm"
                            onClick={() => handleRevoke(file.id)}
                            title="Revoke link"
                          >
                            <Ban size={14} />
                            Revoke
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => handleDelete(file.id)}
                          title="Delete file permanently"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showUpload && (
        <FileUploadModal onClose={() => setShowUpload(false)} onUploaded={handleUploaded} />
      )}

      {latestUpload && (
        <SecretKeyModal uploadResult={latestUpload} onClose={() => setLatestUpload(null)} />
      )}

      {selectedFileId && (
        <FileHistoryDrawer
          fileId={selectedFileId}
          refreshKey={historyRefreshKey}
          onClose={() => setSelectedFileId(null)}
          onRevoke={handleRevoke}
          onDelete={handleDelete}
        />
      )}
    </main>
  );
}
