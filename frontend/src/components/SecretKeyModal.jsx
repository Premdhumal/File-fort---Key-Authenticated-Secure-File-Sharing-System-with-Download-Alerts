import React, { useEffect, useState } from "react";
import QRCode from "qrcode";
import { AlertTriangle, Check, CheckCircle2, Copy, Download, KeyRound, Link2, ShieldCheck, X } from "lucide-react";
import { downloadOfflineVault, formatBytes, formatDateTimeIST } from "../api/client";

export default function SecretKeyModal({ uploadResult, onClose }) {
  const [copiedField, setCopiedField] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [downloadingVault, setDownloadingVault] = useState(false);

  useEffect(() => {
    if (!uploadResult?.totp_uri) {
      setQrDataUrl("");
      return;
    }
    QRCode.toDataURL(uploadResult.totp_uri, { width: 176, margin: 1 })
      .then((url) => setQrDataUrl(url))
      .catch(() => setQrDataUrl(""));
  }, [uploadResult?.totp_uri]);

  if (!uploadResult) return null;

  const isOffline = uploadResult.verification_mode === "offline_vault";
  const shareUrl = `${window.location.origin}/share/${uploadResult.download_token}`;

  const copyText = async (value, field) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 2000);
    } catch {
      // Clipboard fallback ignored if blocked
    }
  };

  const handleDownloadVault = async () => {
    setDownloadingVault(true);
    try {
      await downloadOfflineVault(
        uploadResult.id,
        uploadResult.offline_vault_filename || `${uploadResult.original_filename}.vault.html`
      );
    } finally {
      setDownloadingVault(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="card modal">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <KeyRound size={20} color="#818cf8" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: 700 }}>
              {isOffline ? "Offline Encrypted Vault Ready" : "File Encrypted & Ready to Share"}
            </h2>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        {uploadResult.link_emailed && uploadResult.recipient_email && (
          <div className="alert alert-success">
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              {isOffline ? "Offline vault (.vault.html) emailed to " : "Download link emailed to "}
              <strong>{uploadResult.recipient_email}</strong>.
            </div>
          </div>
        )}

        <div className="alert alert-warning">
          <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Save {isOffline ? "the Password & Authenticator QR/Key" : "this Secret Key"} right now.</strong>{" "}
            It is shown <strong>ONCE</strong> and is never stored on the server.
          </div>
        </div>

        <div style={{ marginBottom: 16, fontSize: "0.88rem", color: "var(--text-muted)" }}>
          <div>
            <strong>File:</strong> {uploadResult.original_filename} ({formatBytes(uploadResult.file_size)})
          </div>
          {!isOffline && (
            <>
              <div>
                <strong>Expires:</strong> {formatDateTimeIST(uploadResult.expires_at)}
              </div>
              <div>
                <strong>Mode:</strong> {uploadResult.one_time ? "One-time download" : "Multi-download until expiry"}
              </div>
            </>
          )}
        </div>

        {isOffline ? (
          <>
            <div className="form-group">
              <label className="form-label">1. Download Offline Encrypted File (Send via WhatsApp / Telegram / Email)</label>
              <button
                type="button"
                className="btn btn-primary"
                style={{ width: "100%" }}
                onClick={handleDownloadVault}
                disabled={downloadingVault}
              >
                <Download size={16} />
                {downloadingVault
                  ? "Downloading..."
                  : `Download ${uploadResult.offline_vault_filename || `${uploadResult.original_filename}.vault.html`}`}
              </button>
            </div>

            <div className="form-group">
              <label className="form-label">2. File Password (Shown Once)</label>
              <div className="copy-box" style={{ borderColor: "rgba(99, 102, 241, 0.5)" }}>
                <KeyRound size={16} color="#818cf8" style={{ flexShrink: 0 }} />
                <span className="mono" style={{ flex: 1, fontWeight: 600, color: "#c7d2fe" }}>
                  {uploadResult.secret_key}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => copyText(uploadResult.secret_key, "key")}
                >
                  {copiedField === "key" ? <Check size={14} /> : <Copy size={14} />}
                  {copiedField === "key" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label">
                3. Offline OTP Setup (Scan with Google / Microsoft Authenticator — Shown Once)
              </label>
              <div
                style={{
                  display: "flex",
                  gap: 14,
                  alignItems: "center",
                  flexWrap: "wrap",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border)",
                  borderRadius: 10,
                  padding: 12,
                }}
              >
                {qrDataUrl && (
                  <img
                    src={qrDataUrl}
                    alt="Offline TOTP Authenticator QR Code"
                    style={{ width: 140, height: 140, borderRadius: 8, background: "#fff", padding: 4 }}
                  />
                )}
                <div style={{ flex: 1, minWidth: 190 }}>
                  <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginBottom: 6 }}>
                    <ShieldCheck size={14} style={{ verticalAlign: "middle", marginRight: 4 }} />
                    Scan this QR code in your Authenticator app to generate 6-digit offline OTPs anytime.
                  </div>
                  <div className="copy-box" style={{ padding: "7px 10px" }}>
                    <span className="mono" style={{ flex: 1, fontSize: "0.75rem" }}>
                      {uploadResult.totp_secret}
                    </span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => copyText(uploadResult.totp_secret, "totp")}
                    >
                      {copiedField === "totp" ? <Check size={13} /> : <Copy size={13} />}
                      {copiedField === "totp" ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </>
        ) : (
          <>
            <div className="form-group">
              <label className="form-label">1. Shareable Download Link</label>
              <div className="copy-box">
                <Link2 size={16} color="#94a3b8" style={{ flexShrink: 0 }} />
                <span className="mono" style={{ flex: 1 }}>
                  {shareUrl}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => copyText(shareUrl, "link")}
                >
                  {copiedField === "link" ? <Check size={14} /> : <Copy size={14} />}
                  {copiedField === "link" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label">2. File Password / Secret Key (Shown Once)</label>
              <div className="copy-box" style={{ borderColor: "rgba(99, 102, 241, 0.5)" }}>
                <KeyRound size={16} color="#818cf8" style={{ flexShrink: 0 }} />
                <span className="mono" style={{ flex: 1, fontWeight: 600, color: "#c7d2fe" }}>
                  {uploadResult.secret_key}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => copyText(uploadResult.secret_key, "key")}
                >
                  {copiedField === "key" ? <Check size={14} /> : <Copy size={14} />}
                  {copiedField === "key" ? "Copied" : "Copy Key"}
                </button>
              </div>
            </div>
          </>
        )}

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 20 }}>
          <button type="button" className="btn btn-primary" onClick={onClose}>
            {isOffline ? "Done" : "I Have Saved the Key"}
          </button>
        </div>
      </div>
    </div>
  );
}
