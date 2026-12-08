import React, { useEffect, useState } from "react";
import { Ban, Check, Copy, Download, ShieldAlert, Trash2, X } from "lucide-react";
import { apiFetch, downloadOfflineVault, formatBytes, formatDateTimeIST } from "../api/client";

export default function FileHistoryDrawer({ fileId, refreshKey = 0, onClose, onRevoke, onDelete }) {
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState("downloads");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!fileId) return;
    setLoading(true);
    setError("");
    apiFetch(`/api/files/${fileId}`)
      .then((data) => setDetail(data))
      .catch((err) => setError(err.message || "Failed to load file history."))
      .finally(() => setLoading(false));
  }, [fileId, refreshKey]);

  if (!fileId) return null;

  const shareUrl = detail ? `${window.location.origin}/share/${detail.file.download_token}` : "";

  const copyLink = async () => {
    if (!shareUrl) return;
    await navigator.clipboard.writeText(shareUrl).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const eventsToRender =
    activeTab === "downloads"
      ? detail?.downloads || []
      : activeTab === "failed"
        ? detail?.failed_attempts || []
        : detail?.all_events || [];

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 18 }}>
          <h2 style={{ fontSize: "1.15rem", fontWeight: 700 }}>File Security & Audit History</h2>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        {loading && <p style={{ color: "var(--text-muted)" }}>Loading audit history...</p>}
        {error && <div className="alert alert-error">{error}</div>}

        {detail && (
          <>
            <div className="card" style={{ padding: 16, marginBottom: 18 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
                <div>
                  <div style={{ fontWeight: 700, fontSize: "1rem" }}>{detail.file.original_filename}</div>
                  <div style={{ fontSize: "0.82rem", color: "var(--text-muted)", marginTop: 4 }}>
                    {formatBytes(detail.file.file_size)} • Expires {formatDateTimeIST(detail.file.expires_at)}
                  </div>
                </div>
                <span className={`badge badge-${detail.file.status}`}>{detail.file.status}</span>
              </div>

              {detail.file.verification_mode !== "offline_vault" ? (
                <div className="copy-box" style={{ marginTop: 12 }}>
                  <span className="mono" style={{ flex: 1, fontSize: "0.78rem" }}>
                    {shareUrl}
                  </span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={copyLink}>
                    {copied ? <Check size={14} /> : <Copy size={14} />}
                    {copied ? "Copied" : "Copy Link"}
                  </button>
                </div>
              ) : (
                <div style={{ marginTop: 12 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      downloadOfflineVault(detail.file.id, `${detail.file.original_filename}.vault.html`)
                    }
                  >
                    <Download size={14} />
                    Download .vault.html
                  </button>
                </div>
              )}

              <div style={{ display: "flex", gap: 14, marginTop: 12, fontSize: "0.82rem", color: "var(--text-muted)" }}>
                <span>Downloads: <strong>{detail.file.download_count}</strong></span>
                <span>Failed Attempts: <strong>{detail.file.failed_attempts}/5</strong></span>
                <span>
                  Mode:{" "}
                  <strong>
                    {detail.file.verification_mode === "offline_vault"
                      ? "Offline Vault + TOTP"
                      : detail.file.verification_mode === "owner_approval"
                        ? "Owner Allow/Deny"
                        : "Email OTP"}
                  </strong>
                </span>
              </div>

              <div style={{ display: "flex", gap: 10, marginTop: 14 }}>
                {detail.file.status === "active" && detail.file.verification_mode !== "offline_vault" && (
                  <button
                    type="button"
                    className="btn btn-warning btn-sm"
                    onClick={() => onRevoke(detail.file.id)}
                  >
                    <Ban size={14} />
                    Revoke Link
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={() => onDelete(detail.file.id)}
                >
                  <Trash2 size={14} />
                  Delete File
                </button>
              </div>
            </div>

            <div className="filter-bar">
              <button
                type="button"
                className={`filter-tab ${activeTab === "downloads" ? "active" : ""}`}
                onClick={() => setActiveTab("downloads")}
              >
                <Download size={13} style={{ marginRight: 4, verticalAlign: "middle" }} />
                Downloads ({detail.downloads.length})
              </button>
              <button
                type="button"
                className={`filter-tab ${activeTab === "failed" ? "active" : ""}`}
                onClick={() => setActiveTab("failed")}
              >
                <ShieldAlert size={13} style={{ marginRight: 4, verticalAlign: "middle" }} />
                Failed Attempts ({detail.failed_attempts.length})
              </button>
              <button
                type="button"
                className={`filter-tab ${activeTab === "all" ? "active" : ""}`}
                onClick={() => setActiveTab("all")}
              >
                All Events ({detail.all_events.length})
              </button>
            </div>

            {eventsToRender.length === 0 ? (
              <p style={{ color: "var(--text-muted)", fontSize: "0.9rem", padding: "12px 0" }}>
                No events recorded in this category yet.
              </p>
            ) : (
              <div style={{ marginTop: 12 }}>
                {eventsToRender.map((ev) => (
                  <div key={ev.id} className="timeline-item">
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong style={{ fontSize: "0.85rem" }}>{ev.event_type}</strong>
                      <span style={{ fontSize: "0.75rem", color: "var(--text-dim)" }}>
                        {formatDateTimeIST(ev.timestamp)}
                      </span>
                    </div>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: 2 }}>
                      IP: <span className="mono">{ev.ip_address}</span>
                    </div>
                    <div style={{ fontSize: "0.76rem", color: "var(--text-dim)", marginTop: 2, wordBreak: "break-word" }}>
                      {ev.user_agent}
                    </div>
                    {ev.details && (
                      <div style={{ fontSize: "0.8rem", color: "#cbd5e1", marginTop: 4 }}>
                        {ev.details}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
