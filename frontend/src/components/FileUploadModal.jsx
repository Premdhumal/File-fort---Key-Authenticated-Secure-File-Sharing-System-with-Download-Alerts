import React, { useRef, useState } from "react";
import { AlertCircle, Lock, Plus, UploadCloud, X } from "lucide-react";
import { apiFetch, formatBytes } from "../api/client";

const MAX_BYTES = 50 * 1024 * 1024;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function FileUploadModal({ onClose, onUploaded }) {
  const inputRef = useRef(null);
  const [file, setFile] = useState(null);
  const [recipientEmails, setRecipientEmails] = useState([]);
  const [emailInput, setEmailInput] = useState("");
  const [expiryPreset, setExpiryPreset] = useState("1440");
  const [customExpiryMinutes, setCustomExpiryMinutes] = useState("30");
  const [oneTime, setOneTime] = useState(false);
  const [verificationMode, setVerificationMode] = useState("otp");
  const [otpToOwner, setOtpToOwner] = useState(false);
  const [customPassword, setCustomPassword] = useState("");
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const selectFile = (candidate) => {
    setError("");
    if (!candidate) return;
    if (candidate.size > MAX_BYTES) {
      setError("File exceeds the 50 MB maximum upload limit.");
      return;
    }
    if (candidate.size === 0) {
      setError("Cannot upload an empty file.");
      return;
    }
    setFile(candidate);
  };

  const addEmailsFromText = (rawText) => {
    const parts = rawText
      .split(/[,;\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (parts.length === 0) return true;

    const next = [...recipientEmails];
    for (const part of parts) {
      if (!EMAIL_RE.test(part)) {
        setError(`Invalid email address: '${part}'`);
        return false;
      }
      if (!next.includes(part)) {
        next.push(part);
      }
    }
    setRecipientEmails(next);
    setEmailInput("");
    setError("");
    return true;
  };

  const removeEmail = (target) => {
    setRecipientEmails((prev) => prev.filter((em) => em !== target));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!file) {
      setError("Please select a file to encrypt and upload.");
      return;
    }

    let finalEmails = [...recipientEmails];
    if (emailInput.trim()) {
      const parts = emailInput
        .split(/[,;\s]+/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      for (const part of parts) {
        if (!EMAIL_RE.test(part)) {
          setError(`Invalid email address: '${part}'`);
          return;
        }
        if (!finalEmails.includes(part)) {
          finalEmails.push(part);
        }
      }
    }

    if (
      verificationMode === "offline_vault" &&
      customPassword.trim() &&
      (customPassword.trim().length < 8 || customPassword.trim().length > 128)
    ) {
      setError("Offline vault password must be between 8 and 128 characters.");
      return;
    }

    const resolvedExpiry =
      expiryPreset === "custom" ? Number.parseInt(customExpiryMinutes, 10) : Number.parseInt(expiryPreset, 10);
    if (!Number.isInteger(resolvedExpiry) || resolvedExpiry < 1 || resolvedExpiry > 43200) {
      setError("Expiry time must be between 1 minute and 43,200 minutes (30 days).");
      return;
    }

    setSubmitting(true);
    setError("");
    try {
      const formData = new FormData();
      formData.append("file", file);
      if (finalEmails.length > 0) {
        formData.append("recipient_email", finalEmails.join(", "));
      }
      formData.append("expiry_minutes", String(resolvedExpiry));
      formData.append("one_time", String(verificationMode === "offline_vault" ? false : oneTime));
      formData.append("verification_mode", verificationMode);
      formData.append("otp_to_owner", String(otpToOwner));
      if (verificationMode === "offline_vault" && customPassword.trim()) {
        formData.append("custom_password", customPassword.trim());
      }

      const result = await apiFetch("/api/files/upload", {
        method: "POST",
        body: formData,
      });
      onUploaded(result);
    } catch (err) {
      setError(err.message || "Upload failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="card modal">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Lock size={20} color="#818cf8" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: 700 }}>Encrypt &amp; Share File</h2>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        {error && (
          <div className="alert alert-error">
            <AlertCircle size={18} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">File (AES-256-GCM encrypted, max 50 MB)</label>
            <div
              className={`dropzone ${dragging ? "dragging" : ""}`}
              onClick={() => inputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                selectFile(e.dataTransfer.files?.[0]);
              }}
            >
              <input
                ref={inputRef}
                type="file"
                style={{ display: "none" }}
                onChange={(e) => selectFile(e.target.files?.[0])}
              />
              <UploadCloud size={28} color="#818cf8" style={{ marginBottom: 8 }} />
              {file ? (
                <div>
                  <div style={{ fontWeight: 600 }}>{file.name}</div>
                  <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                    {formatBytes(file.size)} — click to change
                  </div>
                </div>
              ) : (
                <div>
                  <div style={{ fontWeight: 600 }}>Click or drag a file here</div>
                  <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                    Executables &amp; scripts (.exe, .bat, .ps1, .sh) are blocked
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="verificationMode">
              Protection &amp; Verification Mode
            </label>
            <select
              id="verificationMode"
              className="select"
              value={verificationMode}
              onChange={(e) => setVerificationMode(e.target.value)}
            >
              <option value="otp">Email OTP (6-digit code sent by email)</option>
              <option value="owner_approval">Owner Approval (Allow / Not Allow)</option>
              <option value="offline_vault">Offline Encrypted File (.vault.html + Offline OTP)</option>
            </select>
            <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: 4 }}>
              {verificationMode === "offline_vault"
                ? "Creates a standalone .vault.html file you can send on WhatsApp/Telegram. Unlocks offline with a File Password + Authenticator 6-digit OTP."
                : verificationMode === "owner_approval"
                  ? "Recipient clicks the link and waits for you to click Allow or Not Allow from Dashboard or email."
                  : "Recipient clicks the link and verifies a 6-digit Email OTP before downloading."}
            </div>
          </div>

          {verificationMode === "offline_vault" && (
            <div className="form-group">
              <label className="form-label" htmlFor="customPasswordInput">
                Offline Vault Password (optional — min 8 chars, leave blank to auto-generate)
              </label>
              <input
                id="customPasswordInput"
                type="text"
                className="input mono"
                placeholder="Leave blank for an auto-generated password"
                value={customPassword}
                onChange={(e) => setCustomPassword(e.target.value)}
              />
            </div>
          )}

          <div className="form-group">
            <label className="form-label" htmlFor="recipientEmailInput">
              Recipient Emails (optional — add one or multiple)
            </label>
            {recipientEmails.length > 0 && (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>
                {recipientEmails.map((em) => (
                  <span
                    key={em}
                    className="badge badge-neutral"
                    style={{ padding: "4px 10px", fontSize: "0.78rem", textTransform: "none" }}
                  >
                    {em}
                    <button
                      type="button"
                      onClick={() => removeEmail(em)}
                      aria-label={`Remove ${em}`}
                      style={{
                        background: "none",
                        border: "none",
                        color: "inherit",
                        cursor: "pointer",
                        marginLeft: 4,
                        display: "inline-flex",
                        alignItems: "center",
                      }}
                    >
                      <X size={12} />
                    </button>
                  </span>
                ))}
              </div>
            )}
            <div style={{ display: "flex", gap: 8 }}>
              <input
                id="recipientEmailInput"
                type="text"
                className="input"
                placeholder="alice@example.com, bob@example.com"
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === ",") {
                    e.preventDefault();
                    addEmailsFromText(emailInput);
                  }
                }}
              />
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => addEmailsFromText(emailInput)}
              >
                <Plus size={14} />
                Add
              </button>
            </div>
            <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: 4 }}>
              {verificationMode === "offline_vault"
                ? "If provided, the encrypted .vault.html file is also emailed to all recipients above."
                : "If provided, the download link is automatically emailed to every recipient."}
            </div>
          </div>

          {verificationMode === "otp" && (recipientEmails.length > 0 || emailInput.trim()) && (
            <div className="form-group">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={otpToOwner}
                  onChange={(e) => setOtpToOwner(e.target.checked)}
                />
                <span>Send 6-digit OTP to my owner email instead of the recipients</span>
              </label>
            </div>
          )}

          {verificationMode !== "offline_vault" && (
            <>
              <div className="form-group">
                <label className="form-label" htmlFor="expiryMinutes">
                  Link Expiry
                </label>
                <select
                  id="expiryMinutes"
                  className="select"
                  value={expiryPreset}
                  onChange={(e) => setExpiryPreset(e.target.value)}
                >
                  <option value="15">15 minutes</option>
                  <option value="60">1 hour</option>
                  <option value="360">6 hours</option>
                  <option value="1440">24 hours</option>
                  <option value="10080">7 days</option>
                  <option value="43200">30 days</option>
                  <option value="custom">Custom (minutes)</option>
                </select>
                {expiryPreset === "custom" && (
                  <input
                    type="number"
                    min={1}
                    max={43200}
                    className="input"
                    style={{ marginTop: 8 }}
                    placeholder="Minutes (1 - 43200)"
                    value={customExpiryMinutes}
                    onChange={(e) => setCustomExpiryMinutes(e.target.value)}
                  />
                )}
              </div>

              <div className="form-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={oneTime}
                    onChange={(e) => setOneTime(e.target.checked)}
                  />
                  <span>One-time download (burn link immediately after first download)</span>
                </label>
              </div>
            </>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 22 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting
                ? "Encrypting..."
                : verificationMode === "offline_vault"
                  ? "Encrypt & Create Offline File"
                  : "Encrypt & Generate Link"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
