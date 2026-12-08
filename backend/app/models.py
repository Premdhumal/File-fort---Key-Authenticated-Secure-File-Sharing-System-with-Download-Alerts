"""SQLAlchemy ORM models for users, encrypted files, audit logs, and OTP challenges."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Attach UTC tzinfo to naive datetimes loaded from SQLite."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    files = relationship("SharedFile", back_populates="owner", cascade="all, delete-orphan")


class SharedFile(Base):
    __tablename__ = "shared_files"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), nullable=False, unique=True)
    content_type = Column(String(150), nullable=False, default="application/octet-stream")
    file_size = Column(Integer, nullable=False)

    download_token = Column(String(128), unique=True, index=True, nullable=False)
    recipient_email = Column(Text, nullable=True)

    # Salted Argon2id hash of the secret key, plus per-file KDF salt and GCM nonce.
    # Neither the raw secret key nor the derived AES-256 key is ever persisted.
    key_hash = Column(String(255), nullable=False)
    kdf_salt = Column(String(64), nullable=False)
    nonce = Column(String(64), nullable=False)

    expires_at = Column(DateTime(timezone=True), nullable=False)
    one_time = Column(Boolean, default=False, nullable=False)
    verification_mode = Column(String(32), default="otp", nullable=False)
    otp_to_owner = Column(Boolean, default=False, nullable=False)
    download_count = Column(Integer, default=0, nullable=False)
    failed_attempts = Column(Integer, default=0, nullable=False)
    is_locked = Column(Boolean, default=False, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_downloaded_at = Column(DateTime(timezone=True), nullable=True)

    owner = relationship("User", back_populates="files")
    otp_challenges = relationship(
        "OtpChallenge", back_populates="shared_file", cascade="all, delete-orphan"
    )
    approvals = relationship(
        "DownloadApproval", back_populates="shared_file", cascade="all, delete-orphan"
    )

    @property
    def computed_status(self) -> str:
        """Compute current lifecycle status of the shared file."""
        if self.verification_mode == "offline_vault":
            return "offline"
        if self.is_revoked:
            return "revoked"
        if self.is_locked:
            return "locked"
        if self.one_time and self.download_count >= 1:
            return "downloaded"
        expires = ensure_utc(self.expires_at)
        if expires is not None and utc_now() >= expires:
            return "expired"
        return "active"


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    file_id = Column(String(36), nullable=False, index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    ip_address = Column(String(64), nullable=False)
    user_agent = Column(String(512), nullable=False, default="Unknown")
    details = Column(Text, nullable=True)


class OtpChallenge(Base):
    __tablename__ = "otp_challenges"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_id = Column(String(36), ForeignKey("shared_files.id", ondelete="CASCADE"), nullable=False, index=True)
    otp_hash = Column(String(255), nullable=False)
    sent_to_email = Column(String(255), nullable=False)
    ip_address = Column(String(64), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    shared_file = relationship("SharedFile", back_populates="otp_challenges")


class DownloadApproval(Base):
    __tablename__ = "download_approvals"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_id = Column(String(36), ForeignKey("shared_files.id", ondelete="CASCADE"), nullable=False, index=True)
    decision_token = Column(String(128), unique=True, index=True, nullable=False)
    ip_address = Column(String(64), nullable=False)
    user_agent = Column(String(512), nullable=False, default="Unknown")
    status = Column(String(20), default="pending", nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)

    shared_file = relationship("SharedFile", back_populates="approvals")
