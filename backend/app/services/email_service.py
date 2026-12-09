"""SMTP email notifications (Gmail App Password) and User-Agent / IST formatting."""

import base64
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import logging
import smtplib
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from app.config import get_settings

logger = logging.getLogger("secure_share.email")
try:
    IST = ZoneInfo("Asia/Kolkata")
except ZoneInfoNotFoundError:
    IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def format_browser_device(user_agent: str) -> str:
    """Convert a raw User-Agent string into a concise browser/device label."""
    ua = (user_agent or "").strip()
    if not ua or ua == "Unknown":
        return "Unknown browser/device"

    ua_lower = ua.lower()
    if "edg/" in ua_lower:
        browser = "Microsoft Edge"
    elif "opr/" in ua_lower or "opera" in ua_lower:
        browser = "Opera"
    elif "chrome/" in ua_lower and "safari/" in ua_lower:
        browser = "Chrome"
    elif "firefox/" in ua_lower:
        browser = "Firefox"
    elif "safari/" in ua_lower:
        browser = "Safari"
    elif "curl/" in ua_lower:
        return ua.split(" ")[0]
    elif "python" in ua_lower or "httpx" in ua_lower:
        return ua.split(" ")[0]
    else:
        browser = "Web Browser"

    if "windows" in ua_lower:
        os_name = "Windows"
    elif "iphone" in ua_lower or "ipad" in ua_lower:
        os_name = "iOS"
    elif "android" in ua_lower:
        os_name = "Android"
    elif "mac os x" in ua_lower or "macintosh" in ua_lower:
        os_name = "macOS"
    elif "linux" in ua_lower:
        os_name = "Linux"
    else:
        os_name = "Unknown OS"

    return f"{browser} on {os_name}"


def format_download_alert_message(
    filename: str,
    downloaded_at_utc: datetime,
    ip_address: str,
    user_agent: str,
) -> str:
    """
    Format the required download notification message in IST:
    "Your file '<filename>' was downloaded on <date> at <time> (IST) from IP <ip> using <browser/device>."
    """
    if downloaded_at_utc.tzinfo is None:
        downloaded_at_utc = downloaded_at_utc.replace(tzinfo=timezone.utc)
    ist_dt = downloaded_at_utc.astimezone(IST)
    date_str = ist_dt.strftime("%Y-%m-%d")
    time_str = ist_dt.strftime("%I:%M:%S %p")
    browser_device = format_browser_device(user_agent)
    return (
        f"Your file '{filename}' was downloaded on {date_str} at {time_str} (IST) "
        f"from IP {ip_address} using {browser_device}."
    )


def send_email(
    to_email: str,
    subject: str,
    body: str,
    attachment_bytes: bytes | None = None,
    attachment_filename: str | None = None,
    attachment_mime: str = "text/html",
) -> bool:
    """
    Send an email via Gmail SMTP using an App Password from environment config.

    When SMTP_ENABLED is false or credentials are missing, logs the message instead
    of failing so local development and automated tests remain non-blocking.
    """
    settings = get_settings()
    if not settings.SMTP_ENABLED:
        logger.info("[SMTP_DISABLED] To=%s | Subject=%s | Body=%s", to_email, subject, body)
        return False

    if settings.EMAIL_WEBHOOK_URL.strip():
        payload = {
            "secret": settings.EMAIL_WEBHOOK_SECRET.strip(),
            "to": to_email,
            "subject": subject,
            "body": body,
            "from_name": settings.SMTP_FROM_NAME,
        }
        if attachment_bytes is not None and attachment_filename:
            payload["attachment_name"] = attachment_filename
            payload["attachment_base64"] = base64.b64encode(attachment_bytes).decode("ascii")
            payload["attachment_mime"] = attachment_mime
        try:
            resp = httpx.post(
                settings.EMAIL_WEBHOOK_URL.strip(),
                json=payload,
                follow_redirects=True,
                timeout=20.0,
            )
            if resp.status_code in (200, 201, 202):
                try:
                    data = resp.json()
                except ValueError:
                    logger.error(
                        "Email webhook returned non-JSON response (%s) for %s: %s",
                        resp.status_code,
                        to_email,
                        resp.text[:250],
                    )
                    return False
                if isinstance(data, dict) and data.get("ok") is True:
                    return True
                logger.error("Email webhook rejected send to %s: %s", to_email, data)
                return False
            logger.error("Email webhook failed (%s) sending to %s: %s", resp.status_code, to_email, resp.text)
            return False
        except Exception as exc:
            logger.error("Failed to send email via webhook to %s: %s", to_email, exc)
            return False

    if settings.BREVO_API_KEY.strip():
        sender_email = (settings.BREVO_SENDER_EMAIL or settings.SMTP_USER).strip()
        if not sender_email:
            logger.warning("BREVO_API_KEY is set but BREVO_SENDER_EMAIL/SMTP_USER is missing.")
            return False
        payload = {
            "sender": {"name": settings.SMTP_FROM_NAME, "email": sender_email},
            "to": [{"email": to_email}],
            "subject": subject,
            "textContent": body,
        }
        if attachment_bytes is not None and attachment_filename:
            payload["attachment"] = [
                {
                    "content": base64.b64encode(attachment_bytes).decode("ascii"),
                    "name": attachment_filename,
                }
            ]
        try:
            resp = httpx.post(
                "https://api.brevo.com/v3/smtp/email",
                headers={
                    "api-key": settings.BREVO_API_KEY.strip(),
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                json=payload,
                timeout=15.0,
            )
            if resp.status_code in (200, 201, 202):
                return True
            logger.error("Brevo API failed (%s) sending to %s: %s", resp.status_code, to_email, resp.text)
            return False
        except Exception as exc:
            logger.error("Failed to send email via Brevo API to %s: %s", to_email, exc)
            return False

    if not settings.SMTP_USER or not settings.SMTP_APP_PASSWORD:
        logger.warning("SMTP_ENABLED is true but SMTP_USER/SMTP_APP_PASSWORD is missing.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{settings.SMTP_FROM_NAME} <{settings.SMTP_USER}>"
    msg["To"] = to_email
    msg.set_content(body)
    if attachment_bytes is not None and attachment_filename:
        maintype, _, subtype = attachment_mime.partition("/")
        msg.add_attachment(
            attachment_bytes,
            maintype=maintype or "application",
            subtype=subtype or "octet-stream",
            filename=attachment_filename,
        )

    try:
        if settings.SMTP_PORT == 465:
            with smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as server:
                server.login(settings.SMTP_USER, settings.SMTP_APP_PASSWORD)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.login(settings.SMTP_USER, settings.SMTP_APP_PASSWORD)
                server.send_message(msg)
        return True
    except Exception as exc:
        logger.error("Failed to send email to %s: %s", to_email, exc)
        return False


def send_download_notification(
    owner_email: str,
    filename: str,
    downloaded_at_utc: datetime,
    ip_address: str,
    user_agent: str,
) -> bool:
    """Send immediate download notification to the file owner."""
    body = format_download_alert_message(
        filename=filename,
        downloaded_at_utc=downloaded_at_utc,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    subject = f"Download Alert: '{filename}' was accessed"
    return send_email(owner_email, subject, body)


def send_lockout_alert(
    owner_email: str,
    filename: str,
    ip_address: str,
    user_agent: str,
    max_attempts: int,
) -> bool:
    """Alert the file owner that a share link has been locked due to failed key attempts."""
    ist_now = datetime.now(timezone.utc).astimezone(IST).strftime("%Y-%m-%d %I:%M:%S %p (IST)")
    browser_device = format_browser_device(user_agent)
    body = (
        f"Security Alert: Your shared file '{filename}' has been LOCKED after "
        f"{max_attempts} consecutive failed secret key attempts.\n\n"
        f"Last attempt time: {ist_now}\n"
        f"IP Address: {ip_address}\n"
        f"Browser/Device: {browser_device}\n\n"
        "No further downloads are permitted on this link."
    )
    subject = f"Security Alert: Link locked for '{filename}'"
    return send_email(owner_email, subject, body)


def send_otp_challenge_email(
    target_email: str,
    filename: str,
    otp_code: str,
    risk_score: int,
    ip_address: str,
) -> bool:
    """Send a 6-digit OTP verification code for download verification."""
    body = (
        f"Verification is required to download '{filename}' from IP {ip_address} "
        f"(Risk Score: {risk_score}/100).\n\n"
        f"Your one-time verification code (OTP) is: {otp_code}\n\n"
        "This code expires in 10 minutes. If you did not expect this download, "
        "do not share this code and revoke the link from your dashboard."
    )
    subject = f"Verification Code for '{filename}': {otp_code}"
    return send_email(target_email, subject, body)


def send_share_link_email(
    recipient_email: str,
    owner_name: str,
    filename: str,
    share_url: str,
    expires_at_utc: datetime,
    one_time: bool,
    verification_mode: str,
) -> bool:
    """Email the download link directly to the recipient (without the secret key)."""
    if expires_at_utc.tzinfo is None:
        expires_at_utc = expires_at_utc.replace(tzinfo=timezone.utc)
    ist_exp = expires_at_utc.astimezone(IST).strftime("%Y-%m-%d %I:%M:%S %p (IST)")

    if verification_mode == "owner_approval":
        extra_step = "After entering the password/secret key, the owner will be asked to Allow or Deny your download."
    else:
        extra_step = "After entering the password/secret key, a 6-digit Email OTP verification will be required."

    body = (
        f"{owner_name} has shared an encrypted file with you via SecureVault.\n\n"
        f"File: {filename}\n"
        f"Download Link: {share_url}\n"
        f"Link Mode: {'One-time download' if one_time else 'Standard link'}\n"
        f"Expires: {ist_exp}\n\n"
        "For security, the File Password / Secret Key is NOT included in this email. "
        "Ask the sender for it separately.\n"
        f"{extra_step}\n"
    )
    subject = f"Encrypted File Shared With You: '{filename}'"
    return send_email(recipient_email, subject, body)


def send_offline_vault_email(
    recipient_email: str,
    owner_name: str,
    filename: str,
    vault_html_bytes: bytes | None = None,
    vault_filename: str | None = None,
) -> bool:
    """Email the self-contained offline encrypted .vault.html file (if within size limit)."""
    if vault_html_bytes is not None and vault_filename and len(vault_html_bytes) <= 18 * 1024 * 1024:
        body = (
            f"{owner_name} has shared an offline encrypted file with you via SecureVault.\n\n"
            f"Original File: {filename}\n"
            f"Attached Vault: {vault_filename}\n\n"
            "How to open (works 100% offline):\n"
            "1. Download the attached .vault.html file and open it in Chrome, Edge, Firefox, or Safari.\n"
            "2. Enter the File Password and the 6-digit Offline Authenticator OTP provided separately by the sender.\n"
        )
        return send_email(
            recipient_email,
            f"Offline Encrypted File Shared With You: '{filename}'",
            body,
            attachment_bytes=vault_html_bytes,
            attachment_filename=vault_filename,
            attachment_mime="text/html",
        )
    body = (
        f"{owner_name} encrypted '{filename}' as an offline vault ({vault_filename}).\n"
        "Because the encrypted file exceeds email attachment limits, please ask the sender to share the .vault.html file directly."
    )
    return send_email(recipient_email, f"Offline Encrypted File: '{filename}'", body)


def send_approval_request_email(
    owner_email: str,
    filename: str,
    approval_url: str,
    ip_address: str,
    user_agent: str,
) -> bool:
    """Email the owner with a direct link to Allow or Deny a recipient's download request."""
    ist_now = datetime.now(timezone.utc).astimezone(IST).strftime("%Y-%m-%d %I:%M:%S %p (IST)")
    browser_device = format_browser_device(user_agent)
    body = (
        f"A recipient entered the valid secret key for '{filename}' and is waiting for your approval.\n\n"
        f"Request Time: {ist_now}\n"
        f"IP Address: {ip_address}\n"
        f"Browser/Device: {browser_device}\n\n"
        f"Click here to ALLOW or DO NOT ALLOW this download:\n{approval_url}\n\n"
        "You can also approve or deny pending requests directly from your SecureVault Dashboard."
    )
    subject = f"Approval Required: Download request for '{filename}'"
    return send_email(owner_email, subject, body)
