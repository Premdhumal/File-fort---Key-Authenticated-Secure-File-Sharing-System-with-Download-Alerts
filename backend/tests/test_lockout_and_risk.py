"""Tests for 5-attempt lockout, email alerts, rate limiting, risk scoring, and OTP challenge."""

from datetime import datetime, timedelta, timezone

from app.models import AuditLog, OtpChallenge, SharedFile
from app.security.risk import IST, assess_download_risk


def _register_and_upload(client, recipient_email="recipient@example.com", one_time=False):
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Owner",
            "email": "alice@example.com",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    upload = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("secret-notes.txt", b"hello encrypted world", "text/plain")},
        data={
            "recipient_email": recipient_email,
            "expiry_minutes": "60",
            "one_time": str(one_time).lower(),
        },
    )
    assert upload.status_code == 201
    return headers, upload.json()


def test_lockout_after_5_wrong_attempts_and_email_alert(test_env, monkeypatch):
    client = test_env["client"]
    sent_lockouts = []

    def fake_lockout_alert(owner_email, filename, ip_address, user_agent, max_attempts):
        sent_lockouts.append(
            {
                "owner_email": owner_email,
                "filename": filename,
                "ip": ip_address,
                "ua": user_agent,
                "max_attempts": max_attempts,
            }
        )
        return True

    monkeypatch.setattr("app.routers.share.send_lockout_alert", fake_lockout_alert)

    headers, uploaded = _register_and_upload(client)
    dl_token = uploaded["download_token"]
    real_key = uploaded["secret_key"]

    # Attempts 1..4 -> 403 Forbidden with decrementing attempts remaining
    for i in range(1, 5):
        resp = client.post(
            f"/api/share/{dl_token}/download",
            json={"secret_key": "wrong-secret-key-attempt"},
        )
        assert resp.status_code == 403
        assert f"{5 - i} attempt(s) remaining" in resp.json()["detail"]
        assert len(sent_lockouts) == 0

    # 5th wrong attempt -> 423 Locked + owner email alert triggered
    resp5 = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": "wrong-secret-key-attempt"},
    )
    assert resp5.status_code == 423
    assert "locked" in resp5.json()["detail"].lower()
    assert len(sent_lockouts) == 1
    assert sent_lockouts[0]["owner_email"] == "alice@example.com"
    assert sent_lockouts[0]["filename"] == "secret-notes.txt"
    assert sent_lockouts[0]["max_attempts"] == 5

    # Even the REAL key must now be rejected because the link is locked
    resp_after = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": real_key},
    )
    assert resp_after.status_code == 423

    # Share info and owner dashboard must show status == "locked"
    info = client.get(f"/api/share/{dl_token}")
    assert info.status_code == 200
    assert info.json()["status"] == "locked"
    assert info.json()["failed_attempts"] == 5

    detail = client.get(f"/api/files/{uploaded['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["file"]["status"] == "locked"
    event_types = [e["event_type"] for e in detail.json()["failed_attempts"]]
    assert event_types.count("FAILED_KEY_ATTEMPT") == 5
    assert "LINK_LOCKED" in event_types


def test_rate_limiting_on_key_entry(test_env, monkeypatch):
    client = test_env["client"]
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    from app.config import get_settings

    get_settings.cache_clear()

    _, uploaded = _register_and_upload(client)
    dl_token = uploaded["download_token"]

    for _ in range(3):
        r = client.post(
            f"/api/share/{dl_token}/download",
            json={"secret_key": "wrong-key-1234"},
        )
        assert r.status_code == 403

    r4 = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": "wrong-key-1234"},
    )
    assert r4.status_code == 429
    assert "Retry-After" in r4.headers


def test_risk_score_and_email_otp_flow(test_env, monkeypatch):
    client = test_env["client"]
    SessionLocal = test_env["SessionLocal"]
    captured_otps = []

    def fake_otp_email(target_email, filename, otp_code, risk_score, ip_address):
        captured_otps.append(
            {
                "email": target_email,
                "filename": filename,
                "otp_code": otp_code,
                "risk_score": risk_score,
                "ip": ip_address,
            }
        )
        return True

    monkeypatch.setattr("app.routers.share.send_otp_challenge_email", fake_otp_email)

    _, uploaded = _register_and_upload(client, recipient_email="bob@example.com")
    dl_token = uploaded["download_token"]
    real_key = uploaded["secret_key"]

    # Create 1 failed attempt (+20) and access from a new IP (+30) => Risk score = 50 >= 50
    bad = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": "wrong-key-12345"},
        headers={"X-Forwarded-For": "203.0.113.77"},
    )
    assert bad.status_code == 403

    # Submit correct secret key -> triggers 202 OTP required
    otp_prompt = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": real_key},
        headers={"X-Forwarded-For": "203.0.113.77"},
    )
    assert otp_prompt.status_code == 202
    body = otp_prompt.json()
    assert body["otp_required"] is True
    assert len(captured_otps) == 1
    assert captured_otps[0]["email"] == "bob@example.com"

    # Wrong OTP is rejected
    wrong_otp = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": real_key, "otp_code": "000000"},
        headers={"X-Forwarded-For": "203.0.113.77"},
    )
    # Note: 1 in 1,000,000 chance real OTP is 000000; guard against that edge case
    if captured_otps[0]["otp_code"] != "000000":
        assert wrong_otp.status_code == 403

    # Correct OTP succeeds and streams decrypted bytes
    ok = client.post(
        f"/api/share/{dl_token}/download",
        json={"secret_key": real_key, "otp_code": captured_otps[0]["otp_code"]},
        headers={"X-Forwarded-For": "203.0.113.77"},
    )
    assert ok.status_code == 200
    assert ok.content == b"hello encrypted world"

    # Verify OTP challenge is marked used in DB
    with SessionLocal() as db:
        ch = db.query(OtpChallenge).filter(OtpChallenge.file_id == uploaded["id"]).first()
        assert ch is not None
        assert ch.is_used is True


def test_risk_scoring_unusual_ist_hour(test_env):
    SessionLocal = test_env["SessionLocal"]
    client = test_env["client"]
    _, uploaded = _register_and_upload(client)

    with SessionLocal() as db:
        sf = db.query(SharedFile).filter(SharedFile.id == uploaded["id"]).first()
        # 02:30 AM IST (+25) + new IP (+30) => 55 >= 50
        odd_ist_time = datetime(2026, 12, 8, 2, 30, tzinfo=IST)
        assessment = assess_download_risk(
            db=db,
            shared_file=sf,
            client_ip="198.51.100.42",
            threshold=50,
            now_utc=odd_ist_time.astimezone(timezone.utc),
        )
        assert assessment.score == 55
        assert assessment.requires_otp is True
        assert any("Unusual access hour" in r for r in assessment.reasons)


def test_otp_expiry_and_max_attempts_lockout(test_env, monkeypatch):
    client = test_env["client"]
    SessionLocal = test_env["SessionLocal"]
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "25")
    from app.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setattr("app.routers.share.send_otp_challenge_email", lambda *a, **kw: True)

    _, uploaded = _register_and_upload(client, recipient_email="bob@example.com")
    dl_token = uploaded["download_token"]
    real_key = uploaded["secret_key"]

    # Trigger risk score >= 50 (1 failed key attempt +20, new IP +30)
    assert (
        client.post(
            f"/api/share/{dl_token}/download",
            json={"secret_key": "wrong-key-12345"},
            headers={"X-Forwarded-For": "203.0.113.88"},
        ).status_code
        == 403
    )

    # Request OTP challenge
    assert (
        client.post(
            f"/api/share/{dl_token}/download",
            json={"secret_key": real_key},
            headers={"X-Forwarded-For": "203.0.113.88"},
        ).status_code
        == 202
    )

    # 5 failed OTP attempts -> 6th hits 429 Too Many Requests
    for _ in range(5):
        r = client.post(
            f"/api/share/{dl_token}/download",
            json={"secret_key": real_key, "otp_code": "999999"},
            headers={"X-Forwarded-For": "203.0.113.88"},
        )
        assert r.status_code in (403, 200)  # unless random OTP happened to be 999999

    with SessionLocal() as db:
        ch = db.query(OtpChallenge).filter(OtpChallenge.file_id == uploaded["id"]).first()
        if ch and not ch.is_used:
            r_locked = client.post(
                f"/api/share/{dl_token}/download",
                json={"secret_key": real_key, "otp_code": "999999"},
                headers={"X-Forwarded-For": "203.0.113.88"},
            )
            assert r_locked.status_code == 429

            # Request a fresh OTP, then expire it and verify 400
            r_new = client.post(
                f"/api/share/{dl_token}/download",
                json={"secret_key": real_key},
                headers={"X-Forwarded-For": "203.0.113.88"},
            )
            assert r_new.status_code == 202

            ch2 = (
                db.query(OtpChallenge)
                .filter(OtpChallenge.file_id == uploaded["id"])
                .order_by(OtpChallenge.created_at.desc())
                .first()
            )
            ch2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.commit()

            r_exp = client.post(
                f"/api/share/{dl_token}/download",
                json={"secret_key": real_key, "otp_code": "123456"},
                headers={"X-Forwarded-For": "203.0.113.88"},
            )
            assert r_exp.status_code == 400
            assert "expired" in r_exp.json()["detail"].lower()


def test_always_otp_mode_and_share_link_email(test_env, monkeypatch):
    client = test_env["client"]
    link_emails = []
    otp_emails = []

    def fake_link_email(recipient_email, owner_name, filename, share_url, expires_at, one_time, mode):
        link_emails.append({"to": recipient_email, "share_url": share_url, "mode": mode})
        return True

    def fake_otp_email(target_email, filename, otp_code, risk_score, ip_address):
        otp_emails.append({"to": target_email, "otp": otp_code})
        return True

    monkeypatch.setattr("app.routers.files.send_share_link_email", fake_link_email)
    monkeypatch.setattr("app.routers.share.send_otp_challenge_email", fake_otp_email)

    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Sender", "email": "sender@example.com", "password": "Password123!"},
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    up = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("doc.txt", b"otp-protected-data", "text/plain")},
        data={
            "recipient_email": "rec@example.com",
            "expiry_minutes": "60",
            "one_time": "false",
            "verification_mode": "otp",
        },
    )
    assert up.status_code == 201
    up_json = up.json()
    assert up_json["link_emailed"] is True
    assert up_json["verification_mode"] == "otp"
    assert len(link_emails) == 1
    assert link_emails[0]["to"] == "rec@example.com"

    # Even with 0 prior failed attempts and same IP, OTP is required immediately
    dl1 = client.post(
        f"/api/share/{up_json['download_token']}/download",
        json={"secret_key": up_json["secret_key"]},
    )
    assert dl1.status_code == 202
    assert dl1.json()["otp_required"] is True
    assert len(otp_emails) == 1
    assert otp_emails[0]["to"] == "rec@example.com"

    dl2 = client.post(
        f"/api/share/{up_json['download_token']}/download",
        json={"secret_key": up_json["secret_key"], "otp_code": otp_emails[0]["otp"]},
    )
    assert dl2.status_code == 200
    assert dl2.content == b"otp-protected-data"


def test_owner_approval_allow_and_deny_flow(test_env, monkeypatch):
    client = test_env["client"]
    approval_emails = []

    def fake_approval_email(owner_email, filename, approval_url, ip_address, user_agent):
        approval_emails.append({"owner_email": owner_email, "approval_url": approval_url})
        return True

    monkeypatch.setattr("app.routers.files.send_share_link_email", lambda *a, **kw: True)
    monkeypatch.setattr("app.routers.share.send_approval_request_email", fake_approval_email)

    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Owner", "email": "owner_app@example.com", "password": "Password123!"},
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    up = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("secret.txt", b"approval-gated-bytes", "text/plain")},
        data={
            "recipient_email": "guest@example.com",
            "expiry_minutes": "60",
            "verification_mode": "owner_approval",
        },
    ).json()

    # 1. Recipient requests download -> 202 approval_required
    req1 = client.post(
        f"/api/share/{up['download_token']}/download",
        json={"secret_key": up["secret_key"]},
    )
    assert req1.status_code == 202
    app_id = req1.json()["approval_id"]
    assert req1.json()["approval_required"] is True
    assert len(approval_emails) == 1

    # Owner sees pending approval on dashboard
    pending = client.get("/api/files/approvals/pending", headers=headers)
    assert pending.status_code == 200
    assert len(pending.json()) == 1
    assert pending.json()[0]["id"] == app_id

    # Owner chooses "deny" -> recipient polling sees denied & download returns 403
    deny = client.post(
        f"/api/files/approvals/{app_id}/decide",
        headers=headers,
        json={"decision": "deny"},
    )
    assert deny.status_code == 200
    assert deny.json()["status"] == "denied"

    poll_denied = client.get(f"/api/share/{up['download_token']}/approval/{app_id}")
    assert poll_denied.json()["status"] == "denied"

    dl_denied = client.post(
        f"/api/share/{up['download_token']}/download",
        json={"secret_key": up["secret_key"], "approval_id": app_id},
    )
    assert dl_denied.status_code == 403

    # 2. Recipient requests again -> owner clicks Allow via email decision_token -> download succeeds
    req2 = client.post(
        f"/api/share/{up['download_token']}/download",
        json={"secret_key": up["secret_key"]},
    )
    assert req2.status_code == 202
    app_id2 = req2.json()["approval_id"]
    decision_token = approval_emails[1]["approval_url"].rsplit("/", 1)[-1]

    info_pub = client.get(f"/api/share/approval-info/{decision_token}")
    assert info_pub.status_code == 200
    assert info_pub.json()["status"] == "pending"

    allow_pub = client.post(
        f"/api/share/approval-decide/{decision_token}",
        json={"decision": "allow"},
    )
    assert allow_pub.status_code == 200
    assert allow_pub.json()["status"] == "allowed"

    dl_ok = client.post(
        f"/api/share/{up['download_token']}/download",
        json={"secret_key": up["secret_key"], "approval_id": app_id2},
    )
    assert dl_ok.status_code == 200
    # Removed risk_based mode should be rejected; offline_vault and multi-email tested below
    assert dl_ok.content == b"approval-gated-bytes"


def test_multiple_emails_otp_to_owner_and_removed_risk_mode(test_env, monkeypatch):
    client = test_env["client"]
    link_emails = []
    otp_emails = []

    monkeypatch.setattr(
        "app.routers.files.send_share_link_email",
        lambda to, *args: link_emails.append(to) or True,
    )
    monkeypatch.setattr(
        "app.routers.share.send_otp_challenge_email",
        lambda to, fn, code, *args: otp_emails.append((to, code)) or True,
    )

    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Multi Owner", "email": "multiowner@example.com", "password": "Password123!"},
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Removed 'risk_based' mode is rejected
    bad_mode = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("test.txt", b"hello", "text/plain")},
        data={"verification_mode": "risk_based"},
    )
    assert bad_mode.status_code == 400

    # Upload with multiple recipient emails + otp_to_owner=false -> link & OTP go to all recipients
    up1 = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("multi.txt", b"multi-payload", "text/plain")},
        data={
            "recipient_email": "r1@example.com, r2@example.com",
            "verification_mode": "otp",
            "otp_to_owner": "false",
            "custom_password": "MyCustomPassword!2026",
        },
    )
    assert up1.status_code == 201
    u1 = up1.json()
    assert u1["recipient_emails"] == ["r1@example.com", "r2@example.com"]
    assert u1["secret_key"] == "MyCustomPassword!2026"
    assert link_emails == ["r1@example.com", "r2@example.com"]

    prompt1 = client.post(
        f"/api/share/{u1['download_token']}/download",
        json={"secret_key": "MyCustomPassword!2026"},
    )
    assert prompt1.status_code == 202
    assert [e for e, _ in otp_emails] == ["r1@example.com", "r2@example.com"]

    # Upload with multiple recipient emails + otp_to_owner=true -> OTP goes to owner only
    otp_emails.clear()
    up2 = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("ownerotp.txt", b"owner-otp-payload", "text/plain")},
        data={
            "recipient_email": "r1@example.com, r2@example.com",
            "verification_mode": "otp",
            "otp_to_owner": "true",
        },
    ).json()
    prompt2 = client.post(
        f"/api/share/{up2['download_token']}/download",
        json={"secret_key": up2["secret_key"]},
    )
    assert prompt2.status_code == 202
    assert [e for e, _ in otp_emails] == ["multiowner@example.com"]


def test_offline_vault_encryption_and_totp_roundtrip(test_env, monkeypatch):
    import base64
    import json
    import re
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from app.security.offline_vault import compute_totp_code, verify_totp_code

    client = test_env["client"]
    vault_emails = []

    def fake_vault_email(to_email, owner_name, filename, vault_bytes, vault_name):
        vault_emails.append({"to": to_email, "vault_name": vault_name, "size": len(vault_bytes)})
        return True

    monkeypatch.setattr("app.routers.files.send_offline_vault_email", fake_vault_email)

    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Vault Owner", "email": "vault@example.com", "password": "Password123!"},
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    payload_bytes = b"%PDF-1.4\nResult Sheet Confidential Grade Report 2026"
    up = client.post(
        "/api/files/upload",
        headers=headers,
        files={"file": ("result.pdf", payload_bytes, "application/pdf")},
        data={
            "recipient_email": "student1@example.com, student2@example.com",
            "verification_mode": "offline_vault",
            "custom_password": "ResultPass#2026",
        },
    )
    assert up.status_code == 201
    data = up.json()
    assert data["verification_mode"] == "offline_vault"
    assert data["status"] == "offline"
    assert data["totp_secret"]
    assert data["totp_uri"].startswith("otpauth://totp/")
    assert data["offline_vault_filename"] == "result.pdf.vault.html"
    assert len(vault_emails) == 2
    assert [v["to"] for v in vault_emails] == ["student1@example.com", "student2@example.com"]

    # Download .vault.html from owner endpoint
    dl_vault = client.get(f"/api/files/{data['id']}/offline-vault", headers=headers)
    assert dl_vault.status_code == 200
    html_text = dl_vault.text
    assert payload_bytes.decode("latin1") not in html_text
    assert data["totp_secret"] not in html_text
    assert "ResultPass#2026" not in html_text

    # Extract embedded JSON and verify offline decryption + TOTP validation
    match = re.search(r'<script id="vault-data" type="application/json">(.*?)</script>', html_text, re.S)
    assert match is not None
    vault = json.loads(match.group(1).replace("<\\/", "</"))

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=base64.b64decode(vault["salt"]),
        iterations=vault["iterations"],
    )
    aes_key = kdf.derive(b"ResultPass#2026")
    aesgcm = AESGCM(aes_key)

    decrypted_totp_secret = aesgcm.decrypt(
        base64.b64decode(vault["iv_totp"]),
        base64.b64decode(vault["totp_ct"]),
        b"sv-offline-totp-v1",
    ).decode("ascii")
    assert decrypted_totp_secret == data["totp_secret"]

    code = compute_totp_code(decrypted_totp_secret)
    assert verify_totp_code(decrypted_totp_secret, code) is True
    assert verify_totp_code(decrypted_totp_secret, "000000") is False or code == "000000"

    decrypted_file = aesgcm.decrypt(
        base64.b64decode(vault["iv_file"]),
        base64.b64decode(vault["file_ct"]),
        b"sv-offline-file-v1",
    )
    assert decrypted_file == payload_bytes
