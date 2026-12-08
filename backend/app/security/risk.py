"""Risk scoring engine and Email OTP verification for anomalous downloads."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import List
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.orm import Session

from app.models import AuditLog, SharedFile

try:
    IST = ZoneInfo("Asia/Kolkata")
except ZoneInfoNotFoundError:
    IST = timezone(timedelta(hours=5, minutes=30), name="IST")


@dataclass
class RiskAssessment:
    score: int
    reasons: List[str]
    requires_otp: bool


def assess_download_risk(
    db: Session,
    shared_file: SharedFile,
    client_ip: str,
    threshold: int = 50,
    now_utc: datetime | None = None,
) -> RiskAssessment:
    """
    Compute a risk score (0-100) for a download request based on:
      - Prior failed secret key attempts on this file
      - Unusual access hours (00:00 - 05:00 IST)
      - New / previously unseen IP address for this file
    """
    score = 0
    reasons: List[str] = []

    if shared_file.failed_attempts > 0:
        attempt_points = min(shared_file.failed_attempts * 20, 60)
        score += attempt_points
        reasons.append(
            f"{shared_file.failed_attempts} prior failed key attempt(s) (+{attempt_points})"
        )

    current_utc = now_utc or datetime.now(ZoneInfo("UTC"))
    ist_time = current_utc.astimezone(IST)
    if 0 <= ist_time.hour < 5:
        score += 25
        reasons.append(f"Unusual access hour ({ist_time.strftime('%H:%M')} IST) (+25)")

    known_ips = {
        row[0]
        for row in db.query(AuditLog.ip_address)
        .filter(
            AuditLog.file_id == shared_file.id,
            AuditLog.event_type.in_(["UPLOAD", "DOWNLOAD_SUCCESS"]),
        )
        .all()
    }
    if known_ips and client_ip not in known_ips:
        score += 30
        reasons.append("New IP address not previously seen for this file (+30)")

    score = min(score, 100)
    return RiskAssessment(
        score=score,
        reasons=reasons,
        requires_otp=score >= threshold,
    )


def generate_otp_code() -> str:
    """Generate a cryptographically random 6-digit numeric OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp_code: str) -> str:
    """Return a salted SHA-256 hash of a 6-digit OTP."""
    salt = secrets.token_hex(16)
    digest = hashlib.sha256(f"{salt}:{otp_code}".encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def verify_otp(otp_code: str, stored_hash: str) -> bool:
    """Constant-time verification of a submitted OTP against its salted hash."""
    try:
        salt, expected_digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    actual_digest = hashlib.sha256(f"{salt}:{otp_code}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual_digest, expected_digest)
