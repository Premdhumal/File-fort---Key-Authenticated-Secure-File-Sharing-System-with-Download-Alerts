import React, { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { AlertCircle, CheckCircle2, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { apiFetch, formatDateTimeIST } from "../api/client";

export default function OwnerApprovalPage() {
  const { decisionToken } = useParams();
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setLoading(true);
    setError("");
    apiFetch(`/api/share/approval-info/${encodeURIComponent(decisionToken)}`)
      .then((data) => setInfo(data))
      .catch((err) => setError(err.message || "Approval link not found."))
      .finally(() => setLoading(false));
  }, [decisionToken]);

  const submitDecision = async (decision) => {
    setSubmitting(true);
    setError("");
    try {
      const updated = await apiFetch(`/api/share/approval-decide/${encodeURIComponent(decisionToken)}`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      setInfo((prev) => (prev ? { ...prev, status: updated.status } : prev));
    } catch (err) {
      setError(err.message || "Failed to submit decision.");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return (
      <div className="auth-wrapper">
        <div className="card auth-card" style={{ textAlign: "center" }}>
          <p style={{ color: "var(--text-muted)" }}>Loading approval request...</p>
        </div>
      </div>
    );
  }

  if (error && !info) {
    return (
      <div className="auth-wrapper">
        <div className="card auth-card">
          <div className="alert alert-error" style={{ marginBottom: 0 }}>
            <AlertCircle size={20} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="auth-wrapper">
      <div className="card auth-card" style={{ maxWidth: 480 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
          <ShieldAlert size={24} color="#818cf8" />
          <h1 style={{ fontSize: "1.25rem", fontWeight: 700 }}>Download Approval Request</h1>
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
            Requester IP: <span className="mono">{info.ip_address}</span>
          </div>
          <div style={{ color: "var(--text-muted)", marginTop: 2 }}>
            Browser / Device: {info.browser_device}
          </div>
          <div style={{ color: "var(--text-muted)", marginTop: 2 }}>
            Requested at: {formatDateTimeIST(info.created_at)}
          </div>
          <div style={{ color: "var(--text-muted)", marginTop: 6 }}>
            Status: <span className={`badge badge-${info.status === "allowed" ? "active" : info.status === "denied" ? "locked" : "revoked"}`}>{info.status}</span>
          </div>
        </div>

        {error && (
          <div className="alert alert-error">
            <AlertCircle size={18} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        )}

        {info.status === "pending" ? (
          <div style={{ display: "flex", gap: 10 }}>
            <button
              type="button"
              className="btn btn-primary"
              style={{ flex: 1 }}
              disabled={submitting}
              onClick={() => submitDecision("allow")}
            >
              <ShieldCheck size={16} />
              Allow Download
            </button>
            <button
              type="button"
              className="btn btn-danger"
              style={{ flex: 1 }}
              disabled={submitting}
              onClick={() => submitDecision("deny")}
            >
              <XCircle size={16} />
              Do Not Allow
            </button>
          </div>
        ) : (
          <div className={`alert ${info.status === "allowed" || info.status === "used" ? "alert-success" : "alert-warning"}`} style={{ marginBottom: 0 }}>
            <CheckCircle2 size={18} style={{ flexShrink: 0 }} />
            <span>
              {info.status === "allowed"
                ? "You ALLOWED this download. The recipient can now download the file."
                : info.status === "used"
                  ? "This approval was used and the file has been downloaded."
                  : info.status === "denied"
                    ? "You chose NOT TO ALLOW this download."
                    : "This approval request has expired."}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
