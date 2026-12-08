"""Pydantic schemas for request validation and API responses."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, EmailStr, Field


# --- Auth ---
class UserRegister(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# --- Files ---
class FileUploadResponse(BaseModel):
    id: str
    original_filename: str
    file_size: int
    content_type: str
    download_token: str
    share_url: str
    secret_key: str  # Returned ONCE on upload; never stored or retrievable again
    recipient_email: Optional[str] = None
    recipient_emails: List[str] = []
    expires_at: datetime
    one_time: bool
    verification_mode: str = "otp"
    otp_to_owner: bool = False
    link_emailed: bool = False
    totp_secret: Optional[str] = None
    totp_uri: Optional[str] = None
    offline_vault_filename: Optional[str] = None
    status: str


class FileListItem(BaseModel):
    id: str
    original_filename: str
    file_size: int
    content_type: str
    download_token: str
    share_url: str
    recipient_email: Optional[str] = None
    recipient_emails: List[str] = []
    expires_at: datetime
    one_time: bool
    verification_mode: str = "otp"
    otp_to_owner: bool = False
    download_count: int
    failed_attempts: int
    is_locked: bool
    is_revoked: bool
    status: str
    created_at: datetime
    last_downloaded_at: Optional[datetime] = None


class AuditLogOut(BaseModel):
    id: int
    file_id: str
    event_type: str
    timestamp: datetime
    ip_address: str
    user_agent: str
    details: Optional[str] = None

    model_config = {"from_attributes": True}


class FileDetailResponse(BaseModel):
    file: FileListItem
    downloads: List[AuditLogOut]
    failed_attempts: List[AuditLogOut]
    all_events: List[AuditLogOut]


# --- Public Share / Recipient ---
class ShareInfoResponse(BaseModel):
    original_filename: str
    file_size: int
    content_type: str
    expires_at: datetime
    one_time: bool
    verification_mode: str = "otp"
    status: str
    failed_attempts: int
    max_attempts: int


class ShareDownloadRequest(BaseModel):
    secret_key: str = Field(..., min_length=8, max_length=256)
    otp_code: Optional[str] = Field(default=None, min_length=6, max_length=6)
    approval_id: Optional[str] = Field(default=None, max_length=64)


class OtpRequiredResponse(BaseModel):
    otp_required: bool = True
    message: str
    risk_score: int
    risk_reasons: List[str]
    otp_sent_to: str


class ApprovalRequiredResponse(BaseModel):
    approval_required: bool = True
    approval_id: str
    status: str
    message: str
    expires_at: datetime


class ApprovalStatusResponse(BaseModel):
    id: str
    status: str
    expires_at: datetime


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(allow|deny)$")


class PendingApprovalItem(BaseModel):
    id: str
    file_id: str
    original_filename: str
    ip_address: str
    browser_device: str
    status: str
    created_at: datetime
    expires_at: datetime


class PublicApprovalInfo(BaseModel):
    id: str
    original_filename: str
    ip_address: str
    browser_device: str
    status: str
    created_at: datetime
    expires_at: datetime
