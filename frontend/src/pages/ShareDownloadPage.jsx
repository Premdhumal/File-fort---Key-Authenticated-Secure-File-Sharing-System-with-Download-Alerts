import React, { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileLock2,
  KeyRound,
  ShieldAlert,
} from "lucide-react";
import {
  apiFetch,
  downloadSharedFile,
  formatBytes,
  formatDateTimeIST,
} from "../api/client";

export default function ShareDownloadPage() {
  const { token } = useParams();
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState("");

  const [secretKey, setSecretKey] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [otpChallenge, setOtpChallenge] = useState(null);
  const [otpCode, setOtpCode] = useState("");
  const [approvalChallenge, setApprovalChallenge] = useState(null);

  const [submitting, setSubmitting] = useState(false);
  const [actionError, setActionError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");

  const loadShareInfo = useCallback(async () => {
    setLoading(true);
    setFetchError("");
    try {
      const data = await apiFetch(`/api/share/${encodeURIComponent(token)}`);
      setInfo(data);
    } catch (err) {
      setFetchError(err.message || "Download link is invalid or unavailable.");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    loadShareInfo();
  }, [loadShareInfo]);

  const triggerBrowserDownload = (blob, filename) => {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  };

  useEffect(() => {
    if (!approvalChallenge?.approval_id) return undefined;

    let cancelled = false;
    const poll = async () => {
      try {
        const res = await apiFetch(
          `/api/share/${encodeURIComponent(token)}/approval/${encodeURIComponent(approvalChallenge.approval_id)}`
        );
        if (cancelled) return;

        if (res.status === "allowed") {
          setSubmitting(true);
          try {
            const dl = await downloadSharedFile(
              token,
              secretKey.trim(),
              null,
              approvalChallenge.approval_id
            );
            if (!cancelled && dl.status === "ok") {
              triggerBrowserDownload(dl.blob, dl.filename || info?.original_filename || "file");
              setSuccessMessage(
                `Owner approved! Decrypted and downloaded '${dl.filename}'.`
              );
              setApprovalChallenge(null);
              await loadShareInfo();
            }
          } catch (err) {
            if (!cancelled) {
              setActionError(err.message || "Download failed after approval.");
              setApprovalChallenge(null);
            }
          } finally {
            setSubmitting(false);
          }
        } else if (res.status === "denied") {
          setApprovalChallenge(null);
          setActionError("Access denied: the file owner did not allow this download.");
        } else if (res.status === "expired") {
          setApprovalChallenge(null);
          setActionError("Approval request expired. Submit your secret key again to request access.");
        }
      } catch {
        // Retry on next interval
      }
    };

    const timer = setInterval(poll, 2500);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [approvalChallenge, token, secretKey, info?.original_filename, loadShareInfo]);

  const handleDownload = async (e) => {
    e.preventDefault();
    setActionError("");
    setSuccessMessage("");

    if (!secretKey.trim()) {
      setActionError("Please enter the secret key.");
      return;
    }
    if (otpChallenge && !/^\d{6}$/.test(otpCode.trim())) {
      setActionError("Please enter the 6-digit OTP verification code.");
      return;
    }

    setSubmitting(true);
    try {
      const result = await downloadSharedFile(
        token,
        secretKey.trim(),
        otpChallenge ? otpCode.trim() : null
      );

      if (result.status === "otp_required") {
        setOtpChallenge(result.data);
        setOtpCode("");
      } else if (result.status === "approval_required") {
        setApprovalChallenge(result.data);
      } else if (result.status === "ok") {
        triggerBrowserDownload(result.blob, result.filename || info?.original_filename || "file");
        setSuccessMessage(
          `Decrypted and downloaded '${result.filename}'. The owner has been notified.`
        );
        setOtpChallenge(null);
        setApprovalChallenge(null);
        setOtpCode("");
        await loadShareInfo();
      }
    } catch (err) {
      if (otpChallenge && (err.status === 400 || err.status === 429)) {
        setOtpChallenge(null);
        setOtpCode("");
      }
      setActionError(err.message || "Verification failed.");
      await loadShareInfo();
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return (
      <div className="auth-wrapper">
        <div className="card auth-card" style={{ textAlign: "center" }}>
          <p style={{ color: "var(--text-muted)" }}>Verifying encrypted share link...</p>
        </div>
      </div>
    );
  }

  if (fetchError) {
    return (
      <div className="auth-wrapper">
        <div className="card auth-card">
          <div className="alert alert-error" style={{ marginBottom: 0 }}>
            <AlertCircle size={20} style={{ flexShrink: 0 }} />
            <div>
              <strong>Link Unavailable</strong>
              <div style={{ marginTop: 4 }}>{fetchError}</div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const unavailableReason =
    info.status === "revoked"
      ? "This link was revoked by the file owner."
      : info.status === "locked"
        ? "This link has been locked after 5 failed secret key attempts."
        : info.status === "expired"
          ? "This link has expired."
          : info.status === "downloaded"
            ? "This one-time download link has already been used."
            : null;

  return (
    <div className="auth-wrapper">
      <div className="card auth-card" style={{ maxWidth: 490 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, marginBottom: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <FileLock2 size={24} color="#818cf8" />
            <h1 style={{ fontSize: "1.25rem", fontWeight: 700 }}>Encrypted File Share</h1>
          </div>
          <span className={`badge badge-${info.status}`}>{info.status}</span>
        </div>

        <div
          style={{
            background: "var(--bg-input)",
            border: "1px solid var(--border)",
            borderRadius: 10,
            padding: 14,
            marginBottom: 18,
            fontSize: "0.88rem",
          }}
        >
          <div style={{ fontWeight: 700, fontSize: "1rem", marginBottom: 6 }}>
            {info.original_filename}
          </div>
          <div style={{ color: "var(--text-muted)" }}>
            Size: <strong>{formatBytes(info.file_size)}</strong> •{" "}
            {info.one_time ? "One-time download" : "Standard link"}
            {info.verification_mode === "otp" && " • Email OTP required"}
            {info.verification_mode === "owner_approval" && " • Owner Allow / Not Allow required"}
          </div>
          <div style={{ color: "var(--text-muted)", marginTop: 2 }}>
            Expires: {formatDateTimeIST(info.expires_at)}
          </div>
          <div style={{ color: "var(--text-muted)", marginTop: 2 }}>
            Attempts remaining:{" "}
            <strong>{Math.max(0, info.max_attempts - info.failed_attempts)}</strong> /{" "}
            {info.max_attempts}
          </div>
        </div>

        {successMessage && (
          <div className="alert alert-success">
            <CheckCircle2 size={18} style={{ flexShrink: 0 }} />
            <span>{successMessage}</span>
          </div>
        )}

        {unavailableReason ? (
          !successMessage && (
            <div className="alert alert-warning" style={{ marginBottom: 0 }}>
              <ShieldAlert size={20} style={{ flexShrink: 0 }} />
              <div>{unavailableReason}</div>
            </div>
          )
        ) : (
          <form onSubmit={handleDownload}>
            {actionError && (
              <div className="alert alert-error">
                <AlertCircle size={18} style={{ flexShrink: 0 }} />
                <span>{actionError}</span>
              </div>
            )}

            {otpChallenge && (
              <div className="alert alert-info">
                <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
                <div>
                  <strong>Email OTP Verification Required</strong>
                  <div style={{ marginTop: 4 }}>{otpChallenge.message}</div>
                  <div style={{ marginTop: 4, fontSize: "0.82rem" }}>
                    Code sent to: <strong>{otpChallenge.otp_sent_to}</strong>
                  </div>
                </div>
              </div>
            )}

            {approvalChallenge && (
              <div className="alert alert-info">
                <Clock size={18} style={{ flexShrink: 0, marginTop: 2 }} />
                <div>
                  <strong>Waiting for Owner Approval (Allow / Not Allow)</strong>
                  <div style={{ marginTop: 4 }}>{approvalChallenge.message}</div>
                  <div style={{ marginTop: 4, fontSize: "0.8rem", color: "var(--text-muted)" }}>
                    Your download will start automatically as soon as the owner clicks <strong>Allow</strong>.
                  </div>
                </div>
              </div>
            )}

            <div className="form-group">
              <label className="form-label" htmlFor="secretKeyInput">
                Secret Decryption Key
              </label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  id="secretKeyInput"
                  type={showKey ? "text" : "password"}
                  className="input mono"
                  required
                  placeholder="Enter the secret key shared by the owner"
                  value={secretKey}
                  onChange={(e) => setSecretKey(e.target.value)}
                  disabled={Boolean(otpChallenge) || Boolean(approvalChallenge)}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setShowKey((prev) => !prev)}
                  aria-label="Toggle secret key visibility"
                >
                  {showKey ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {otpChallenge && (
              <div className="form-group">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                  <label className="form-label" htmlFor="otpInput" style={{ marginBottom: 0 }}>
                    6-Digit Email OTP Code
                  </label>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => {
                      setOtpChallenge(null);
                      setOtpCode("");
                      setActionError("");
                    }}
                  >
                    Reset / Request New Code
                  </button>
                </div>
                <input
                  id="otpInput"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  className="input mono"
                  required
                  placeholder="123456"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ""))}
                />
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%", marginTop: 6 }}
              disabled={submitting || Boolean(approvalChallenge)}
            >
              {submitting ? (
                "Decrypting & Verifying..."
              ) : approvalChallenge ? (
                <>
                  <Clock size={16} />
                  Waiting for Owner Decision...
                </>
              ) : otpChallenge ? (
                <>
                  <KeyRound size={16} />
                  Verify OTP & Download
                </>
              ) : (
                <>
                  <Download size={16} />
                  Decrypt & Download File
                </>
              )}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
