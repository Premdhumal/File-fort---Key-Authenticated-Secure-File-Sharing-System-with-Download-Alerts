# SecureVault — Secure File Sharing System

A full-stack zero-knowledge encrypted file sharing web application built with **FastAPI**, **SQLite (SQLAlchemy)**, **Python `cryptography` (AES-256-GCM)**, **React (Vite)**, and **Gmail SMTP** notifications.

---

## Architecture Overview

SecureVault separates **encrypted storage**, **key verification**, and **key distribution** so that neither the server nor the database can decrypt stored files without the recipient's secret key/password:

- **AES-256-GCM Encryption at Rest (`backend/app/security/crypto.py`)**:
  1. On upload, the backend generates a random 192-bit per-file key and a 256-bit random `download_token`.
  2. A 256-bit AES key is derived using **HKDF-SHA256** with a per-file 16-byte `kdf_salt`.
  3. The file is encrypted using **AES-256-GCM** with a unique 96-bit `nonce` per file and the file UUID bound as Associated Authenticated Data (AAD). Only the encrypted `.enc` blob is written to disk.
  4. The per-file key is encrypted/wrapped via `wrap_secret_key` (`AES-256-GCM` with HKDF server wrapping key) so recipients unlock files purely through **Email OTP** or **Owner Allow / Not Allow** without typing a separate file password.
- **Three Protection & Verification Modes**:
  1. **Email OTP (`otp`)**: Sends a 6-digit Email OTP (to all specified recipients, or to the owner's email when `otp_to_owner` is enabled or no recipients are set) before decryption.
  2. **Owner Approval (`owner_approval`)**: Pauses the download (`202 Accepted`) and notifies the owner (Dashboard banner + email link `/approve/{token}`) to click **Allow** or **Not Allow**.
  3. **Offline Encrypted File (`offline_vault`, `backend/app/security/offline_vault.py`)**: Generates a standalone `<filename>.vault.html` encrypted with **PBKDF2-HMAC-SHA256** (`310,000` iterations) + **AES-256-GCM** and unlocked offline using **both** the **File Password** (custom or auto-generated) and the **RFC 6238 Offline 6-digit TOTP** (Google/Microsoft Authenticator QR code). Works 100% offline in any browser when shared via WhatsApp, Telegram, or email.
- **Multi-Recipient Sharing**:
  - Accepts one or multiple comma-separated recipient emails on upload and emails either the download link or the `.vault.html` attachment (`<= 18 MB`) to every listed recipient.
- **Authentication, Abuse Prevention & Auditing (`backend/app/security/`)**:
  - Owner registration/login uses **bcrypt** password hashing and signed **JWT** bearer tokens.
  - Sliding-window **rate limiter** on the public key-entry endpoint (`429 Too Many Requests`).
  - Automatic **5-attempt lockout** (`423 Locked`) with immediate owner email alert.
  - Full **Audit Log** (`audit_logs` table) recording uploads, link emails, downloads, failed attempts, lockouts, OTP events, approvals, revocations, and deletions with IP & User-Agent.
  - Strict filename sanitization, blocked executable extensions, 50 MB size cap, CORS restrictions, and defensive HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `CSP`, `Cache-Control: no-store`).
- **Owner Notifications (`backend/app/services/email_service.py`)**:
  - Uses Gmail SMTP with an App Password from `.env` to send IST-formatted download notifications, lockout alerts, share links, approval links, and OTP verification codes.

---

## System Flow Diagram

```mermaid
sequenceDiagram
    actor Owner
    participant UI as React Frontend
    participant API as FastAPI Backend
    participant DB as SQLite + Encrypted Disk
    participant SMTP as Gmail SMTP
    actor Recipient

    Owner->>UI: Register / Login (JWT + bcrypt)
    Owner->>UI: Upload file + mode (OTP / Allow-Deny / Offline Vault) + recipient email(s)
    UI->>API: POST /api/files/upload
    API->>API: Encrypt with AES-256-GCM & wrap key (or build .vault.html + TOTP)
    API->>DB: Save .enc or .vault.html, UPLOAD audit log
    opt Recipient email(s) provided
        API->>SMTP: Email share link (or .vault.html) to all recipients
    end
    API-->>UI: Return share_url (+ TOTP QR if offline_vault)

    Recipient->>UI: Open /share/{token} (no login required)
    Recipient->>UI: Request OTP or Owner Approval
    UI->>API: POST /api/share/{token}/download
    API->>API: Rate limit + status check

    alt mode == owner_approval
        API->>DB: Create pending DownloadApproval
        API->>SMTP: Email Allow / Not Allow link to Owner
        API-->>UI: 202 Approval Required (UI polls until Allow/Deny)
    else mode == otp
        API->>DB: Store hashed 6-digit OtpChallenge
        API->>SMTP: Email 6-digit OTP
        API-->>UI: 202 OTP Required -> Recipient submits OTP
        alt Wrong OTP 5 times
            API->>DB: Set is_locked=True + log LINK_LOCKED
            API->>SMTP: Send Lockout Alert email to Owner
            API-->>UI: 423 Locked
        end
    end
    API->>DB: Unwrap key, verify GCM tag & decrypt in memory
    API->>DB: Increment download_count + log DOWNLOAD_SUCCESS
    API->>SMTP: Email Owner (IST timestamp, IP, browser/device)
    API-->>UI: Stream decrypted file
```

---

## Project Structure

```text
HACKERSYSTEM/
├── .dockerignore
├── .env.example
├── Dockerfile                   # Multi-stage Node + Python single-container build
├── railway.toml                 # Railway deployment config
├── render.yaml                  # Render Docker + persistent disk config
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── storage/                 # Encrypted .enc and .vault.html files
│   ├── app/
│   │   ├── main.py              # FastAPI app, CORS, security headers, SPA serving
│   │   ├── config.py            # Environment settings
│   │   ├── database.py          # SQLAlchemy engine & session
│   │   ├── models.py            # User, SharedFile, AuditLog, OtpChallenge, DownloadApproval
│   │   ├── schemas.py           # Pydantic schemas
│   │   ├── security/            # auth, crypto, offline_vault, rate_limit, risk, validation
│   │   ├── services/            # email_service (Gmail SMTP + IST formatting)
│   │   └── routers/             # auth, files, share
│   └── tests/                   # pytest unit & E2E tests
└── frontend/
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── api/client.js
        ├── context/AuthContext.jsx
        ├── components/          # Navbar, FileUploadModal, SecretKeyModal, FileHistoryDrawer
        └── pages/               # LoginPage, RegisterPage, DashboardPage, ShareDownloadPage, OwnerApprovalPage
```

---

## Local Setup & Run

### 1. Configure Environment Variables

Copy `.env.example` to `.env` in the project root and set a strong `JWT_SECRET_KEY`:

```bash
cp .env.example .env
```

#### Gmail App Password Setup
1. Enable **2-Step Verification** on your Google account.
2. Go to **Google Account -> Security -> App passwords** and create an App Password.
3. Set in `.env`:
   ```env
   SMTP_ENABLED=true
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=465
   SMTP_USER=your-email@gmail.com
   SMTP_APP_PASSWORD=your16charapppassword
   ```
   *(If `SMTP_ENABLED=false`, email notifications are logged to the backend console instead of sending over SMTP.)*

### 2. Backend Setup & Run (FastAPI)

```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs are available at `http://127.0.0.1:8000/docs`.

### 3. Frontend Setup & Run (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:8000`.

---

## Production Deployment (Single-Container Docker / Railway / Render)

The included [Dockerfile](Dockerfile) builds `frontend/dist` and serves both the React SPA and the FastAPI `/api/*` backend from a single container (`--workers 1` so the in-memory rate limiter works consistently).

### Option A: Railway (Recommended)
1. Push this repository to GitHub (`.env` and `*.db` are gitignored).
2. Create a new Railway project from the GitHub repo — Railway automatically uses `railway.toml` + `Dockerfile`.
3. Add a **Volume** mounted at **`/data`** (stores `/data/secure_share.db` and `/data/storage`).
4. Set Railway **Variables**:
   - `JWT_SECRET_KEY` = random 32+ character secret
   - `SMTP_ENABLED` = `true`
   - `SMTP_USER` = your Gmail address
   - `SMTP_APP_PASSWORD` = your 16-character Gmail App Password
   - *(Railway sets `PORT` and `RAILWAY_PUBLIC_DOMAIN` automatically; `config.py` derives `FRONTEND_URL` and CORS from `RAILWAY_PUBLIC_DOMAIN`, or you can set `FRONTEND_URL` explicitly.)*
5. Generate a public domain in Railway networking and open `https://<your-domain>`.

### Option B: Render (Blueprint via `render.yaml`)
1. Connect the repo in Render using `render.yaml` (paid instance required for the `/data` persistent disk and outbound SMTP).
2. Fill in `SMTP_USER`, `SMTP_APP_PASSWORD`, and `FRONTEND_URL` in Render's environment variables.

### Option C: Local Docker Run
```bash
docker build -t securevault .
docker run -d -p 8000:8000 \
  -v securevault_data:/data \
  -e JWT_SECRET_KEY="replace-with-strong-32-plus-char-secret" \
  -e FRONTEND_URL="http://localhost:8000" \
  -e SMTP_ENABLED=false \
  securevault
```

---

## Running Unit & Integration Tests

From the project root (or `backend/`):

```bash
pytest backend/tests -v
```

Tests cover:
- AES-256-GCM encryption/decryption round-trips, unique nonces/salts, and GCM tag tamper detection
- Argon2id secret key hashing/verification and bcrypt password hashing
- 5-attempt lockout + owner lockout email alert
- Sliding-window rate limiting (`429`)
- Email OTP verification, OTP expiry (`400`), max OTP attempts (`429`), multi-recipient emails, and `otp_to_owner` routing
- Owner Approval (`Allow` / `Not Allow`) via dashboard and email decision link
- Offline Encrypted Vault (`.vault.html`) PBKDF2-SHA256 + AES-256-GCM encryption and RFC 6238 TOTP verification
- Full end-to-end flow: register, login, upload, IST download email format, one-time consumption, expiry, revocation, cross-owner isolation, and deletion
