const API_BASE = import.meta.env.VITE_API_URL || "";

export function getStoredToken() {
  return localStorage.getItem("sv_token");
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem("sv_token", token);
  } else {
    localStorage.removeItem("sv_token");
  }
}

export async function apiFetch(path, options = {}) {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  const contentType = res.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const data = isJson ? await res.json().catch(() => null) : null;

  if (!res.ok) {
    const err = new Error(data?.detail || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }

  return data;
}

export async function downloadSharedFile(token, secretKey, otpCode = null, approvalId = null) {
  const body = { secret_key: secretKey };
  if (otpCode) {
    body.otp_code = otpCode;
  }
  if (approvalId) {
    body.approval_id = approvalId;
  }

  const res = await fetch(`${API_BASE}/api/share/${encodeURIComponent(token)}/download`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  if (res.status === 202) {
    const data = await res.json();
    if (data?.approval_required) {
      return { status: "approval_required", data };
    }
    return { status: "otp_required", data };
  }

  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const err = new Error(data?.detail || `Download failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }

  const disposition = res.headers.get("content-disposition") || "";
  let filename = "downloaded_file";
  const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  const stdMatch = disposition.match(/filename="([^"]+)"/i);
  if (utf8Match) {
    filename = decodeURIComponent(utf8Match[1]);
  } else if (stdMatch) {
    filename = stdMatch[1];
  }

  const blob = await res.blob();
  return { status: "ok", blob, filename };
}

export async function downloadOfflineVault(fileId, fallbackFilename = "encrypted.vault.html") {
  const token = getStoredToken();
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(`${API_BASE}/api/files/${encodeURIComponent(fileId)}/offline-vault`, {
    headers,
  });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new Error(data?.detail || `Failed to download offline vault (${res.status})`);
  }
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}

export function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function formatDateTimeIST(isoString) {
  if (!isoString) return "—";
  const normalized = isoString.endsWith("Z") || isoString.includes("+") ? isoString : `${isoString}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  }) + " IST";
}
