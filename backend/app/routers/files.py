"""Owner file management endpoints: upload, list, audit history, revoke, delete."""

from datetime import timedelta
import io
import re
from typing import List, Optional
from urllib.parse import quote
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, DownloadApproval, SharedFile, User, ensure_utc, utc_now
from app.schemas import (
    ApprovalDecisionRequest,
    ApprovalStatusResponse,
    AuditLogOut,
    FileDetailResponse,
    FileListItem,
    FileUploadResponse,
    PendingApprovalItem,
)
from app.security.auth import get_current_user
from app.security.crypto import (
    encrypt_file_bytes,
    generate_download_token,
    generate_secret_key,
    hash_secret_key,
    wrap_secret_key,
)
from app.security.offline_vault import (
    build_offline_vault_html,
    build_totp_uri,
    generate_totp_secret,
)
from app.security.validation import read_validated_upload
from app.services.email_service import (
    format_browser_device,
    send_offline_vault_email,
    send_share_link_email,
)

router = APIRouter(prefix="/api/files", tags=["Owner Files"])
_email_adapter = TypeAdapter(EmailStr)
VALID_VERIFICATION_MODES = {"otp", "owner_approval", "offline_vault"}


def parse_recipient_emails(raw: Optional[str]) -> List[str]:
    """Parse and validate one or more comma/semicolon/newline-separated email addresses."""
    if not raw or not raw.strip():
        return []
    tokens = [part.strip() for part in re.split(r"[,;\n\r]+", raw) if part.strip()]
    cleaned: List[str] = []
    seen = set()
    for token in tokens:
        try:
            valid = str(_email_adapter.validate_python(token)).lower()
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Recipient email address '{token}' is invalid.",
            ) from exc
        if valid not in seen:
            seen.add(valid)
            cleaned.append(valid)
    return cleaned


def get_client_ip(request: Request) -> str:
    """Extract client IP address safely."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "127.0.0.1"


def get_user_agent(request: Request) -> str:
    """Extract User-Agent header bounded to 500 characters."""
    return (request.headers.get("user-agent") or "Unknown")[:500]


def _split_saved_emails(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    return [e.strip() for e in raw.split(",") if e.strip()]


def _to_file_list_item(shared_file: SharedFile, frontend_url: str) -> FileListItem:
    base_url = frontend_url.rstrip("/")
    return FileListItem(
        id=shared_file.id,
        original_filename=shared_file.original_filename,
        file_size=shared_file.file_size,
        content_type=shared_file.content_type,
        download_token=shared_file.download_token,
        share_url=f"{base_url}/share/{shared_file.download_token}",
        recipient_email=shared_file.recipient_email,
        recipient_emails=_split_saved_emails(shared_file.recipient_email),
        expires_at=shared_file.expires_at,
        one_time=shared_file.one_time,
        verification_mode=shared_file.verification_mode,
        otp_to_owner=shared_file.otp_to_owner,
        download_count=shared_file.download_count,
        failed_attempts=shared_file.failed_attempts,
        is_locked=shared_file.is_locked,
        is_revoked=shared_file.is_revoked,
        status=shared_file.computed_status,
        created_at=shared_file.created_at,
        last_downloaded_at=shared_file.last_downloaded_at,
    )


@router.post("/upload", response_model=FileUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    recipient_email: Optional[str] = Form(default=None),
    expiry_minutes: int = Form(default=1440),
    one_time: bool = Form(default=False),
    verification_mode: str = Form(default="otp"),
    otp_to_owner: bool = Form(default=False),
    custom_password: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Encrypt an uploaded file with AES-256-GCM at rest.
    Supports Email OTP, Owner Allow/Deny Approval, and Offline Encrypted File (.vault.html + TOTP).
    """
    settings = get_settings()

    if expiry_minutes < 1 or expiry_minutes > 43200:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Expiry time must be between 1 minute and 30 days (43200 minutes).",
        )

    cleaned_mode = (verification_mode or "otp").strip().lower()
    if cleaned_mode not in VALID_VERIFICATION_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification mode. Use 'otp', 'owner_approval', or 'offline_vault'.",
        )

    recipient_list = parse_recipient_emails(recipient_email)
    joined_recipients = ", ".join(recipient_list) if recipient_list else None

    if cleaned_mode == "offline_vault" and custom_password and custom_password.strip():
        secret_key = custom_password.strip()
        if len(secret_key) < 8 or len(secret_key) > 128:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Offline vault password must be between 8 and 128 characters.",
            )
    else:
        secret_key = generate_secret_key()

    filename, content_type, plaintext = await read_validated_upload(
        file, settings.max_file_size_bytes
    )

    file_id = str(uuid.uuid4())
    download_token = generate_download_token()
    key_hash = hash_secret_key(secret_key)

    totp_secret: Optional[str] = None
    totp_uri: Optional[str] = None
    offline_vault_filename: Optional[str] = None
    vault_bytes: Optional[bytes] = None
    wrapped_key: Optional[str] = None

    if cleaned_mode == "offline_vault":
        totp_secret = generate_totp_secret()
        totp_uri = build_totp_uri(totp_secret, filename, current_user.email)
        vault_html = build_offline_vault_html(
            plaintext=plaintext,
            filename=filename,
            content_type=content_type,
            password=secret_key,
            totp_secret_b32=totp_secret,
        )
        vault_bytes = vault_html.encode("utf-8")
        stored_filename = f"{file_id}.vault.html"
        offline_vault_filename = f"{filename}.vault.html"
        (settings.storage_path / stored_filename).write_bytes(vault_bytes)
        kdf_salt_b64 = "offline-pbkdf2"
        nonce_b64 = "offline-gcm"
    else:
        ciphertext, kdf_salt_b64, nonce_b64 = encrypt_file_bytes(plaintext, secret_key, file_id)
        stored_filename = f"{file_id}.enc"
        (settings.storage_path / stored_filename).write_bytes(ciphertext)
        wrapped_key = wrap_secret_key(secret_key, settings.JWT_SECRET_KEY, file_id)

    now = utc_now()
    expires_at = now + timedelta(minutes=expiry_minutes)

    shared_file = SharedFile(
        id=file_id,
        owner_id=current_user.id,
        original_filename=filename,
        stored_filename=stored_filename,
        content_type=content_type,
        file_size=len(plaintext),
        download_token=download_token,
        recipient_email=joined_recipients,
        key_hash=key_hash,
        kdf_salt=kdf_salt_b64,
        nonce=nonce_b64,
        wrapped_key=wrapped_key,
        expires_at=expires_at,
        one_time=one_time,
        verification_mode=cleaned_mode,
        otp_to_owner=otp_to_owner,
    )
    db.add(shared_file)

    client_ip = get_client_ip(request)
    user_agent = get_user_agent(request)
    db.add(
        AuditLog(
            file_id=file_id,
            owner_id=current_user.id,
            event_type="UPLOAD",
            timestamp=now,
            ip_address=client_ip,
            user_agent=user_agent,
            details=f"Uploaded '{filename}' ({len(plaintext)} bytes), one_time={one_time}, mode={cleaned_mode}",
        )
    )

    share_url = f"{settings.resolved_frontend_url}/share/{download_token}"
    link_emailed = False
    if recipient_list:
        link_emailed = True
        db.add(
            AuditLog(
                file_id=file_id,
                owner_id=current_user.id,
                event_type="SHARE_LINK_EMAILED",
                timestamp=now,
                ip_address=client_ip,
                user_agent=user_agent,
                details=f"Sent share email to {joined_recipients}",
            )
        )
        for recipient_addr in recipient_list:
            if cleaned_mode == "offline_vault":
                background_tasks.add_task(
                    send_offline_vault_email,
                    recipient_addr,
                    current_user.full_name,
                    filename,
                    vault_bytes,
                    offline_vault_filename,
                )
            else:
                background_tasks.add_task(
                    send_share_link_email,
                    recipient_addr,
                    current_user.full_name,
                    filename,
                    share_url,
                    expires_at,
                    one_time,
                    cleaned_mode,
                )

    db.commit()
    db.refresh(shared_file)

    return FileUploadResponse(
        id=shared_file.id,
        original_filename=shared_file.original_filename,
        file_size=shared_file.file_size,
        content_type=shared_file.content_type,
        download_token=shared_file.download_token,
        share_url=share_url,
        secret_key=secret_key if cleaned_mode == "offline_vault" else None,
        recipient_email=shared_file.recipient_email,
        recipient_emails=recipient_list,
        expires_at=shared_file.expires_at,
        one_time=shared_file.one_time,
        verification_mode=shared_file.verification_mode,
        otp_to_owner=shared_file.otp_to_owner,
        link_emailed=link_emailed,
        totp_secret=totp_secret,
        totp_uri=totp_uri,
        offline_vault_filename=offline_vault_filename,
        status=shared_file.computed_status,
    )


@router.get("", response_model=List[FileListItem])
def list_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all shared files uploaded by the authenticated owner."""
    settings = get_settings()
    files = (
        db.query(SharedFile)
        .filter(SharedFile.owner_id == current_user.id)
        .order_by(SharedFile.created_at.desc())
        .all()
    )
    return [_to_file_list_item(f, settings.resolved_frontend_url) for f in files]


@router.get("/approvals/pending", response_model=List[PendingApprovalItem])
def list_pending_approvals(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List pending owner Allow / Not Allow download requests for the authenticated owner."""
    now = utc_now()
    rows = (
        db.query(DownloadApproval, SharedFile.original_filename)
        .join(SharedFile, DownloadApproval.file_id == SharedFile.id)
        .filter(
            SharedFile.owner_id == current_user.id,
            DownloadApproval.status == "pending",
        )
        .order_by(DownloadApproval.created_at.desc())
        .all()
    )
    items: List[PendingApprovalItem] = []
    for approval, fname in rows:
        exp = ensure_utc(approval.expires_at)
        if exp is not None and now >= exp:
            continue
        items.append(
            PendingApprovalItem(
                id=approval.id,
                file_id=approval.file_id,
                original_filename=fname,
                ip_address=approval.ip_address,
                browser_device=format_browser_device(approval.user_agent),
                status=approval.status,
                created_at=approval.created_at,
                expires_at=approval.expires_at,
            )
        )
    return items


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalStatusResponse)
def decide_pending_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Allow or deny a pending recipient download request from the owner dashboard."""
    row = (
        db.query(DownloadApproval, SharedFile)
        .join(SharedFile, DownloadApproval.file_id == SharedFile.id)
        .filter(
            DownloadApproval.id == approval_id,
            SharedFile.owner_id == current_user.id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")

    approval, shared_file = row
    now = utc_now()
    exp = ensure_utc(approval.expires_at)
    if exp is not None and now >= exp:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Approval request has expired.")

    if approval.status != "pending":
        return ApprovalStatusResponse(id=approval.id, status=approval.status, expires_at=approval.expires_at)

    new_status = "allowed" if payload.decision == "allow" else "denied"
    approval.status = new_status
    approval.decided_at = now
    db.add(
        AuditLog(
            file_id=shared_file.id,
            owner_id=current_user.id,
            event_type="APPROVAL_ALLOWED" if new_status == "allowed" else "APPROVAL_DENIED",
            timestamp=now,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            details=f"Owner chose '{new_status}' for request from IP {approval.ip_address}",
        )
    )
    db.commit()
    return ApprovalStatusResponse(id=approval.id, status=approval.status, expires_at=approval.expires_at)


@router.get("/audit/all", response_model=List[AuditLogOut])
def list_owner_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return recent audit events across all files owned by the user."""
    bounded_limit = max(1, min(limit, 500))
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.owner_id == current_user.id)
        .order_by(AuditLog.timestamp.desc())
        .limit(bounded_limit)
        .all()
    )
    return [AuditLogOut.model_validate(entry) for entry in logs]


@router.get("/{file_id}/offline-vault")
def download_offline_vault(
    file_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Download the self-contained offline encrypted .vault.html file for sharing."""
    settings = get_settings()
    shared_file = (
        db.query(SharedFile)
        .filter(SharedFile.id == file_id, SharedFile.owner_id == current_user.id)
        .first()
    )
    if not shared_file:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    if shared_file.verification_mode != "offline_vault":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This file is not an offline encrypted vault.",
        )
    vault_path = settings.storage_path / shared_file.stored_filename
    if not vault_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Offline vault file not found.")

    vault_bytes = vault_path.read_bytes()
    vault_name = f"{shared_file.original_filename}.vault.html"
    quoted = quote(vault_name)
    return StreamingResponse(
        io.BytesIO(vault_bytes),
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{vault_name}"; filename*=UTF-8\'\'{quoted}',
            "Content-Length": str(len(vault_bytes)),
            "Cache-Control": "no-store",
        },
    )


@router.get("/{file_id}", response_model=FileDetailResponse)
def get_file_detail(
    file_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get metadata, download history, and failed attempt history for a specific file."""
    settings = get_settings()
    shared_file = (
        db.query(SharedFile)
        .filter(SharedFile.id == file_id, SharedFile.owner_id == current_user.id)
        .first()
    )
    if not shared_file:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    events = (
        db.query(AuditLog)
        .filter(AuditLog.file_id == file_id, AuditLog.owner_id == current_user.id)
        .order_by(AuditLog.timestamp.desc())
        .all()
    )
    serialized = [AuditLogOut.model_validate(e) for e in events]
    downloads = [e for e in serialized if e.event_type == "DOWNLOAD_SUCCESS"]
    failed = [
        e
        for e in serialized
        if e.event_type in ("FAILED_KEY_ATTEMPT", "LINK_LOCKED", "OTP_FAILED", "RATE_LIMITED")
    ]

    return FileDetailResponse(
        file=_to_file_list_item(shared_file, settings.resolved_frontend_url),
        downloads=downloads,
        failed_attempts=failed,
        all_events=serialized,
    )


@router.post("/{file_id}/revoke", response_model=FileListItem)
def revoke_link(
    file_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Immediately revoke a file's download link."""
    settings = get_settings()
    shared_file = (
        db.query(SharedFile)
        .filter(SharedFile.id == file_id, SharedFile.owner_id == current_user.id)
        .first()
    )
    if not shared_file:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    if not shared_file.is_revoked:
        shared_file.is_revoked = True
        db.add(
            AuditLog(
                file_id=file_id,
                owner_id=current_user.id,
                event_type="LINK_REVOKED",
                timestamp=utc_now(),
                ip_address=get_client_ip(request),
                user_agent=get_user_agent(request),
                details=f"Link revoked for '{shared_file.original_filename}'",
            )
        )
        db.commit()
        db.refresh(shared_file)

    return _to_file_list_item(shared_file, settings.resolved_frontend_url)


@router.delete("/{file_id}")
def delete_file(
    file_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Permanently delete the encrypted file from disk and remove its record."""
    settings = get_settings()
    shared_file = (
        db.query(SharedFile)
        .filter(SharedFile.id == file_id, SharedFile.owner_id == current_user.id)
        .first()
    )
    if not shared_file:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    storage_file = settings.storage_path / shared_file.stored_filename
    if storage_file.exists():
        storage_file.unlink()

    filename = shared_file.original_filename
    db.delete(shared_file)
    db.add(
        AuditLog(
            file_id=file_id,
            owner_id=current_user.id,
            event_type="FILE_DELETED",
            timestamp=utc_now(),
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            details=f"Permanently deleted '{filename}'",
        )
    )
    db.commit()
    return {"detail": "File deleted permanently."}
