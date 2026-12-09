"""End-to-end API tests: auth, encrypted storage, download + IST alert, one-time mode, expiry, revoke, delete."""

from datetime import datetime, timedelta, timezone
import re

from app.models import SharedFile
from app.services.email_service import format_download_alert_message


def test_download_alert_message_ist_format():
    # 2026-12-08 09:00:00 UTC == 2026-12-08 02:30:00 PM IST
    dt_utc = datetime(2026, 12, 8, 9, 0, 0, tzinfo=timezone.utc)
    msg = format_download_alert_message(
        filename="contract.pdf",
        downloaded_at_utc=dt_utc,
        ip_address="203.0.113.5",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    )
    assert (
        msg
        == "Your file 'contract.pdf' was downloaded on 2026-12-08 at 02:30:00 PM (IST) "
        "from IP 203.0.113.5 using Chrome on Windows."
    )


def test_full_owner_to_recipient_e2e_flow(test_env, monkeypatch):
    client = test_env["client"]
    storage_dir = test_env["storage_dir"]
    SessionLocal = test_env["SessionLocal"]
    download_emails = []
    otp_emails = []
    link_emails = []

    def fake_download_notif(owner_email, filename, downloaded_at_utc, ip_address, user_agent):
        download_emails.append(
            {
                "owner_email": owner_email,
                "message": format_download_alert_message(
                    filename, downloaded_at_utc, ip_address, user_agent
                ),
            }
        )
        return True

    def fake_otp_email(target_email, filename, otp_code, risk_score, ip_address):
        otp_emails.append({"to": target_email, "otp": otp_code})
        return True

    def fake_link_email(recipient_email, owner_name, filename, share_url, expires_at, one_time, mode):
        link_emails.append({"to": recipient_email, "share_url": share_url, "mode": mode})
        return True

    monkeypatch.setattr("app.routers.share.send_download_notification", fake_download_notif)
    monkeypatch.setattr("app.routers.share.send_otp_challenge_email", fake_otp_email)
    monkeypatch.setattr("app.routers.files.send_share_link_email", fake_link_email)

    # 1. Register & login
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Priya Sharma",
            "email": "priya@example.com",
            "password": "MySecurePassword#2026",
        },
    )
    assert reg.status_code == 201

    login = client.post(
        "/api/auth/login",
        json={"email": "priya@example.com", "password": "MySecurePassword#2026"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # 2. Upload file (one-time download enabled)
    original_bytes = b"%PDF-1.4\nSimulated confidential PDF content 1234567890"
    upload = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("../../evil/report.pdf", original_bytes, "application/pdf")},
        data={
            "recipient_email": "partner@example.com",
            "expiry_minutes": "120",
            "one_time": "true",
        },
    )
    assert upload.status_code == 201
    up_data = upload.json()
    assert up_data["original_filename"] == "report.pdf"
    assert up_data["secret_key"]
    secret_key = up_data["secret_key"]
    dl_token = up_data["download_token"]

    # Verify encrypted file on disk is NOT plaintext and raw secret key is NOT in DB
    enc_files = list(storage_dir.glob("*.enc"))
    assert len(enc_files) == 1
    assert enc_files[0].read_bytes() != original_bytes
    assert original_bytes not in enc_files[0].read_bytes()

    with SessionLocal() as db:
        sf = db.query(SharedFile).filter(SharedFile.id == up_data["id"]).first()
        assert sf is not None
        assert sf.key_hash != secret_key
        assert secret_key not in sf.key_hash

    # Verify list endpoint never exposes secret_key
    listed = client.get("/api/files", headers=headers)
    assert listed.status_code == 200
    assert "secret_key" not in listed.json()[0]

    # 3. Recipient checks share link metadata (no auth required)
    info = client.get(f"/api/share/{dl_token}")
    assert info.status_code == 200
    assert info.json()["original_filename"] == "report.pdf"
    assert info.json()["status"] == "active"
    assert info.json()["one_time"] is True

    # 4. Recipient submits secret key -> Email OTP challenge -> verifies OTP & downloads
    dl_prompt = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": secret_key},
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0 Safari/537.36"},
    )
    assert dl_prompt.status_code == 202
    assert dl_prompt.json()["otp_required"] is True
    assert len(link_emails) == 1
    assert link_emails[0]["to"] == "partner@example.com"
    assert len(otp_emails) == 1
    assert otp_emails[0]["to"] == "partner@example.com"

    dl = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": secret_key, "otp_code": otp_emails[0]["otp"]},
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0 Safari/537.36"},
    )
    assert dl.status_code == 200
    assert dl.content == original_bytes
    assert "X-Content-Type-Options" in dl.headers
    assert dl.headers["X-Frame-Options"] == "DENY"

    # Owner received IST email notification
    assert len(download_emails) == 1
    assert download_emails[0]["owner_email"] == "priya@example.com"
    assert re.search(
        r"Your file 'report\.pdf' was downloaded on \d{4}-\d{2}-\d{2} at \d{2}:\d{2}:\d{2} [AP]M \(IST\) from IP .+ using Chrome on Windows\.",
        download_emails[0]["message"],
    )

    # 5. One-time link cannot be downloaded a second time
    dl2 = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": secret_key},
    )
    assert dl2.status_code == 410

    # 6. Dashboard shows status 'downloaded' and 1 download history entry
    detail = client.get(f"/api/files/{up_data['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["file"]["status"] == "downloaded"
    assert len(detail.json()["downloads"]) == 1

    # 7. Delete file removes encrypted blob from disk and DB record
    deleted = client.delete(f"/api/files/{up_data['id']}", headers=headers)
    assert deleted.status_code == 200
    assert list(storage_dir.glob("*.enc")) == []


def test_revoke_and_expiry_and_blocked_extension(test_env):
    client = test_env["client"]
    SessionLocal = test_env["SessionLocal"]

    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob Owner",
            "email": "bob@example.com",
            "password": "Password12345!",
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Blocked executable extension
    bad_ext = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        data={"expiry_minutes": "60"},
    )
    assert bad_ext.status_code == 400

    # Valid upload -> revoke
    up1 = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("notes.txt", b"data1", "text/plain")},
        data={"expiry_minutes": "60", "one_time": "false"},
    ).json()
    rev = client.post(f"/api/files/{up1['id']}/revoke", headers=headers)
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    dl_rev = client.post(
        f"/api/share/{up1['download_token']}/download",
        json={"secret_key": up1["secret_key"]},
    )
    assert dl_rev.status_code == 410

    # Valid upload -> simulate expiry
    up2 = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("notes2.txt", b"data2", "text/plain")},
        data={"expiry_minutes": "60", "one_time": "false"},
    ).json()
    with SessionLocal() as db:
        sf = db.query(SharedFile).filter(SharedFile.id == up2["id"]).first()
        sf.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    dl_exp = client.post(
        f"/api/share/{up2['download_token']}/download",
        json={"secret_key": up2["secret_key"]},
    )
    assert dl_exp.status_code == 410
    assert "expired" in dl_exp.json()["detail"].lower()


def test_owner_isolation_and_upload_validation(test_env, monkeypatch):
    client = test_env["client"]

    # Owner 1 registers and uploads a file
    reg1 = client.post(
        "/api/auth/register",
        json={
            "full_name": "Owner One",
            "email": "owner1@example.com",
            "password": "PasswordOne123!",
        },
    )
    h1 = {"Authorization": f"Bearer {reg1.json()['access_token']}"}

    # Empty file rejected
    empty_resp = client.post(
        "/api/files/upload",
        headers=h1,
        files={"file": ("empty.txt", b"", "text/plain")},
        data={"expiry_minutes": "60"},
    )
    assert empty_resp.status_code == 400

    # Double-extension executable blocked
    double_ext = client.post(
        "/api/files/upload",
        headers=h1,
        files={"file": ("invoice.pdf.exe", b"payload", "application/octet-stream")},
        data={"expiry_minutes": "60"},
    )
    assert double_ext.status_code == 400

    # Invalid expiry rejected
    bad_exp = client.post(
        "/api/files/upload",
        headers=h1,
        files={"file": ("ok.txt", b"hello", "text/plain")},
        data={"expiry_minutes": "0"},
    )
    assert bad_exp.status_code == 400

    # Oversized upload rejected (413) when MAX_FILE_SIZE_MB is 1 MB
    monkeypatch.setenv("MAX_FILE_SIZE_MB", "1")
    from app.config import get_settings

    get_settings.cache_clear()
    oversized = client.post(
        "/api/files/upload",
        headers=h1,
        files={"file": ("big.bin", b"A" * (1024 * 1024 + 10), "application/octet-stream")},
        data={"expiry_minutes": "60"},
    )
    assert oversized.status_code == 413

    monkeypatch.setenv("MAX_FILE_SIZE_MB", "50")
    get_settings.cache_clear()

    # Valid upload by Owner 1
    up1 = client.post(
        "/api/files/upload",
        headers=h1,
        files={"file": ("private.txt", b"owner1 secret", "text/plain")},
        data={"expiry_minutes": "60"},
    ).json()

    # Owner 2 registers and cannot access, revoke, or delete Owner 1's file
    reg2 = client.post(
        "/api/auth/register",
        json={
            "full_name": "Owner Two",
            "email": "owner2@example.com",
            "password": "PasswordTwo123!",
        },
    )
    h2 = {"Authorization": f"Bearer {reg2.json()['access_token']}"}

    assert client.get(f"/api/files/{up1['id']}", headers=h2).status_code == 404
    assert client.post(f"/api/files/{up1['id']}/revoke", headers=h2).status_code == 404
    assert client.delete(f"/api/files/{up1['id']}", headers=h2).status_code == 404


def test_spa_serving_and_railway_url_resolution(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.main import _register_spa_routes

    # Verify RAILWAY_PUBLIC_DOMAIN auto-configures resolved_frontend_url and CORS
    s = Settings(RAILWAY_PUBLIC_DOMAIN="securevault-prod.up.railway.app")
    assert s.resolved_frontend_url == "https://securevault-prod.up.railway.app"
    assert "https://securevault-prod.up.railway.app" in s.allowed_origins_list

    # Verify SPA serving routes index.html for client paths and 404 for unknown /api paths
    dist_dir = tmp_path / "dist"
    (dist_dir / "assets").mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>SecureVault SPA</body></html>", encoding="utf-8")
    (dist_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    spa_app = FastAPI()

    @spa_app.get("/api/health")
    def health():
        return {"status": "ok"}

    _register_spa_routes(spa_app, dist_dir)
    with TestClient(spa_app) as c:
        assert c.get("/api/health").json() == {"status": "ok"}
        assert c.get("/api/does-not-exist").status_code == 404
        assert c.get("/").status_code == 200
        assert "SecureVault SPA" in c.get("/").text
        assert "SecureVault SPA" in c.get("/share/random-token").text
        assert c.get("/assets/app.js").status_code == 200


def test_brevo_https_email_api_with_attachment(monkeypatch):
    from app.config import get_settings
    from app.services.email_service import send_email

    captured = {}

    class FakeResponse:
        status_code = 201
        text = '{"messageId":"<ok>"}'

    def fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        return FakeResponse()

    monkeypatch.setenv("SMTP_ENABLED", "true")
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-key")
    monkeypatch.setenv("BREVO_SENDER_EMAIL", "sender@gmail.com")
    get_settings.cache_clear()
    monkeypatch.setattr("app.services.email_service.httpx.post", fake_post)

    ok = send_email(
        to_email="rec@example.com",
        subject="Test Subject",
        body="Hello over HTTPS",
        attachment_bytes=b"<html>vault</html>",
        attachment_filename="doc.pdf.vault.html",
    )
    get_settings.cache_clear()

    assert ok is True
    assert captured["url"] == "https://api.brevo.com/v3/smtp/email"
    assert captured["headers"]["api-key"] == "xkeysib-test-key"
    assert captured["json"]["sender"]["email"] == "sender@gmail.com"
    assert captured["json"]["to"] == [{"email": "rec@example.com"}]
    assert captured["json"]["attachment"][0]["name"] == "doc.pdf.vault.html"


def test_google_apps_script_email_webhook(monkeypatch):
    from app.config import get_settings
    from app.services.email_service import send_email

    captured = {}

    class FakeResponse:
        status_code = 200
        text = '{"ok": true}'

        def json(self):
            return {"ok": True}

    def fake_post(url, json=None, follow_redirects=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        captured["follow_redirects"] = follow_redirects
        return FakeResponse()

    monkeypatch.setenv("SMTP_ENABLED", "true")
    monkeypatch.setenv("EMAIL_WEBHOOK_URL", "https://script.google.com/macros/s/fake-id/exec")
    monkeypatch.setenv("EMAIL_WEBHOOK_SECRET", "my-hook-secret")
    get_settings.cache_clear()
    monkeypatch.setattr("app.services.email_service.httpx.post", fake_post)

    ok = send_email(
        to_email="rec@example.com",
        subject="OTP Code",
        body="Your code is 123456",
        attachment_bytes=b"<html>vault</html>",
        attachment_filename="doc.pdf.vault.html",
    )
    get_settings.cache_clear()

    assert ok is True
    assert captured["url"] == "https://script.google.com/macros/s/fake-id/exec"
    assert captured["follow_redirects"] is True
    assert captured["json"]["secret"] == "my-hook-secret"
    assert captured["json"]["to"] == "rec@example.com"
    assert captured["json"]["attachment_name"] == "doc.pdf.vault.html"
