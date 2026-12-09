"""Offline encrypted .vault.html builder using AES-256-GCM and RFC 6238 TOTP (no separate password needed)."""

import base64
import hashlib
import hmac
import html
import json
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_AAD_FILE = b"sv-offline-file-v2"


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret compatible with Authenticator apps."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def decode_base32_secret(secret_b32: str) -> bytes:
    """Decode an unpadded Base32 TOTP secret to raw bytes."""
    cleaned = secret_b32.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding, casefold=True)


def compute_totp_code(
    secret_b32: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6
) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    key = decode_base32_secret(secret_b32)
    timestamp = int(time.time()) if for_time is None else int(for_time)
    counter = timestamp // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % (10 ** digits):0{digits}d}"


def verify_totp_code(
    secret_b32: str, code: str, for_time: Optional[int] = None, window: int = 1
) -> bool:
    """Verify a 6-digit TOTP code allowing +-window 30s intervals for clock skew."""
    cleaned = code.strip()
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    now = int(time.time()) if for_time is None else int(for_time)
    for delta in range(-window, window + 1):
        expected = compute_totp_code(secret_b32, for_time=now + (delta * 30))
        if hmac.compare_digest(cleaned, expected):
            return True
    return False


def build_totp_uri(secret_b32: str, filename: str, owner_email: str) -> str:
    """Build an otpauth:// URI for scanning into Google/Microsoft Authenticator."""
    label = f"SecureVault:{filename} ({owner_email})"
    return (
        f"otpauth://totp/{quote(label)}"
        f"?secret={secret_b32}&issuer=SecureVault&algorithm=SHA1&digits=6&period=30"
    )


def build_offline_vault_html(
    plaintext: bytes,
    filename: str,
    content_type: str,
    totp_secret_b32: str,
    password: Optional[str] = None,  # Kept optional for signature compatibility; unused
) -> str:
    """
    Create a self-contained offline HTML vault encrypted with AES-256-GCM
    and unlocked offline using only the 6-digit Authenticator TOTP code.
    """
    del password
    aes_key = secrets.token_bytes(32)
    iv_file = secrets.token_bytes(12)
    file_ct = AESGCM(aes_key).encrypt(iv_file, plaintext, _AAD_FILE)

    payload = {
        "v": 2,
        "filename": filename,
        "content_type": content_type or "application/octet-stream",
        "size": len(plaintext),
        "totp_secret": totp_secret_b32,
        "aes_key": base64.b64encode(aes_key).decode("ascii"),
        "iv_file": base64.b64encode(iv_file).decode("ascii"),
        "file_ct": base64.b64encode(file_ct).decode("ascii"),
    }
    json_payload = json.dumps(payload).replace("</", "<\\/")
    safe_title = html.escape(filename)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecureVault Offline File — {safe_title}</title>
  <style>
    :root {{ color-scheme: dark; }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(circle at top right, #172554 0%, #0b1120 55%);
      color: #f1f5f9;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }}
    .card {{
      width: 100%;
      max-width: 470px;
      background: #161f33;
      border: 1px solid #26334d;
      border-radius: 14px;
      padding: 28px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
    }}
    .badge {{
      display: inline-block;
      font-size: 12px;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 999px;
      background: rgba(99, 102, 241, 0.16);
      color: #c7d2fe;
      margin-bottom: 10px;
    }}
    h1 {{ font-size: 20px; margin-bottom: 6px; }}
    .meta {{
      background: #0f172a;
      border: 1px solid #26334d;
      border-radius: 10px;
      padding: 12px 14px;
      margin: 14px 0 18px;
      font-size: 13px;
      color: #94a3b8;
    }}
    .meta strong {{ color: #f1f5f9; font-size: 14px; display: block; margin-bottom: 4px; }}
    label {{ display: block; font-size: 13px; font-weight: 600; color: #94a3b8; margin-bottom: 6px; }}
    input {{
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #374a6d;
      background: #0f172a;
      color: #f1f5f9;
      font-size: 16px;
      letter-spacing: 0.18em;
      text-align: center;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      margin-bottom: 14px;
      outline: none;
    }}
    input:focus {{ border-color: #6366f1; }}
    button {{
      width: 100%;
      padding: 11px 16px;
      border: none;
      border-radius: 9px;
      background: #6366f1;
      color: #fff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }}
    button:disabled {{ opacity: 0.6; cursor: not-allowed; }}
    .alert {{
      padding: 11px 13px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 14px;
      display: none;
    }}
    .alert-err {{ background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.4); color: #fca5a5; }}
    .alert-ok {{ background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.4); color: #6ee7b7; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">AES-256-GCM • Offline Authenticator Vault</span>
    <h1>Unlock Protected File</h1>
    <p style="font-size:13px;color:#94a3b8;">
      Works 100% offline. Enter the 6-digit Offline OTP from the owner's Authenticator app.
    </p>

    <div class="meta">
      <strong id="fileName">{safe_title}</strong>
      <span id="fileInfo">Encrypted size: {len(plaintext)} bytes</span>
    </div>

    <div id="errBox" class="alert alert-err"></div>
    <div id="okBox" class="alert alert-ok"></div>

    <form id="unlockForm">
      <label for="otpInput">6-Digit Offline OTP (Authenticator)</label>
      <input id="otpInput" type="text" inputmode="numeric" maxlength="6" required placeholder="123456" />

      <button id="unlockBtn" type="submit">Verify OTP &amp; Open File</button>
    </form>
  </div>

  <script id="vault-data" type="application/json">{json_payload}</script>
  <script>
    (function () {{
      const vault = JSON.parse(document.getElementById("vault-data").textContent);
      const form = document.getElementById("unlockForm");
      const otpInput = document.getElementById("otpInput");
      const errBox = document.getElementById("errBox");
      const okBox = document.getElementById("okBox");
      const btn = document.getElementById("unlockBtn");

      function formatSize(bytes) {{
        if (!bytes) return "0 B";
        const u = ["B", "KB", "MB", "GB"];
        const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), u.length - 1);
        return (bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2) + " " + u[i];
      }}
      document.getElementById("fileInfo").textContent = "Original size: " + formatSize(vault.size) + " • Offline AES-256-GCM";

      function showErr(msg) {{
        okBox.style.display = "none";
        errBox.textContent = msg;
        errBox.style.display = "block";
      }}
      function showOk(msg) {{
        errBox.style.display = "none";
        okBox.textContent = msg;
        okBox.style.display = "block";
      }}

      function b64ToBytes(b64) {{
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
      }}

      function base32ToBytes(b32) {{
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        const clean = b32.toUpperCase().replace(/[^A-Z2-7]/g, "");
        let bits = 0, value = 0;
        const out = [];
        for (let i = 0; i < clean.length; i++) {{
          value = (value << 5) | alphabet.indexOf(clean[i]);
          bits += 5;
          if (bits >= 8) {{
            out.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
          }}
        }}
        return new Uint8Array(out);
      }}

      async function verifyTotp(secretB32, code) {{
        const keyBytes = base32ToBytes(secretB32);
        const hmacKey = await crypto.subtle.importKey(
          "raw",
          keyBytes,
          {{ name: "HMAC", hash: "SHA-1" }},
          false,
          ["sign"]
        );
        const nowSec = Math.floor(Date.now() / 1000);
        const baseCounter = Math.floor(nowSec / 30);
        for (let delta = -1; delta <= 1; delta++) {{
          const c = baseCounter + delta;
          const buf = new ArrayBuffer(8);
          const view = new DataView(buf);
          view.setUint32(0, Math.floor(c / 4294967296), false);
          view.setUint32(4, c >>> 0, false);
          const sig = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, buf));
          const offset = sig[sig.length - 1] & 0x0f;
          const binCode =
            ((sig[offset] & 0x7f) << 24) |
            ((sig[offset + 1] & 0xff) << 16) |
            ((sig[offset + 2] & 0xff) << 8) |
            (sig[offset + 3] & 0xff);
          const totp = String(binCode % 1000000).padStart(6, "0");
          if (totp === code) return true;
        }}
        return false;
      }}

      form.addEventListener("submit", async function (e) {{
        e.preventDefault();
        errBox.style.display = "none";
        okBox.style.display = "none";

        if (!window.crypto || !window.crypto.subtle) {{
          showErr("Please open this .vault.html file in Chrome, Edge, Firefox, or Safari (in-app previews disable WebCrypto).");
          return;
        }}

        const otp = otpInput.value.replace(/\\D/g, "");
        if (otp.length !== 6) {{ showErr("Enter the 6-digit Offline OTP code."); return; }}

        btn.disabled = true;
        btn.textContent = "Verifying & Decrypting...";
        try {{
          const otpValid = await verifyTotp(vault.totp_secret, otp);
          if (!otpValid) {{
            showErr("Invalid or expired 6-digit Offline OTP code.");
            return;
          }}

          const enc = new TextEncoder();
          const aesKey = await crypto.subtle.importKey(
            "raw",
            b64ToBytes(vault.aes_key),
            {{ name: "AES-GCM" }},
            false,
            ["decrypt"]
          );

          const plainBuf = await crypto.subtle.decrypt(
            {{
              name: "AES-GCM",
              iv: b64ToBytes(vault.iv_file),
              additionalData: enc.encode("sv-offline-file-v2")
            }},
            aesKey,
            b64ToBytes(vault.file_ct)
          );

          const blob = new Blob([plainBuf], {{ type: vault.content_type || "application/octet-stream" }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = vault.filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 5000);
          showOk("Verified and decrypted '" + vault.filename + "'. Download started.");
        }} catch (err) {{
          showErr("Decryption failed: " + (err && err.message ? err.message : "Unknown error"));
        }} finally {{
          btn.disabled = false;
          btn.textContent = "Verify OTP & Open File";
        }}
      }});
    }})();
  </script>
</body>
</html>
"""
