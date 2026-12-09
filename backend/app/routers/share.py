"""Public recipient share endpoints: inspect share link, verify key/OTP, and stream download."""

from datetime import timedelta
import io
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, DownloadApproval, OtpChallenge, SharedFile, User, ensure_utc, utc_now
from app.routers.files import get_client_ip, get_user_agent
from app.schemas import (
    ApprovalDecisionRequest,
    ApprovalRequiredResponse,
    ApprovalStatusResponse,
    OtpRequiredResponse,
    PublicApprovalInfo,
    ShareDownloadRequest,
    ShareInfoResponse,
)
from app.security.crypto import (
    decrypt_file_bytes,
    generate_download_token,
    unwrap_secret_key,
    verify_secret_key,
)
from app.security.rate_limit import rate_limiter
from app.security.risk import (
    assess_download_risk,
    generate_otp_code,
    hash_otp,
    verify_otp,
)
from app.services.email_service import (
    format_browser_device,
    send_approval_request_email,
    send_download_notification,
    send_lockout_alert,
    send_otp_challenge_email,
)

router = APIRouter(prefix="/api/share", tags=["Recipient Share"])


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked_local = local[0] + "*" if local else "*"
    else:
        masked_local = local[0] + ("*" * (len(local) - 2)) + local[-1]
    return f"{masked_local}@{domain}"


def _ensure_link_available(shared_file: SharedFile) -> None:
    if shared_file.verification_mode == "offline_vault":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This file uses Offline Encrypted Vault mode. Open the downloaded .vault.html file in a browser.",
        )
    file_status = shared_file.computed_status
    if file_status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="This download link has been revoked by the owner.",
        )
    if file_status == "locked":
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="This download link is locked due to too many failed secret key attempts.",
        )
    if file_status == "downloaded":
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="This one-time download link has already been used.",
        )
    if file_status == "expired":
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="This download link has expired.",
        )


@router.get("/approval-info/{decision_token}", response_model=PublicApprovalInfo)
def get_public_approval_info(decision_token: str, db: Session = Depends(get_db)):
    """Return details for an owner email Allow / Not Allow link."""
    row = (
        db.query(DownloadApproval, SharedFile)
        .join(SharedFile, DownloadApproval.file_id == SharedFile.id)
        .filter(DownloadApproval.decision_token == decision_token)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval link not found.")
    approval, shared_file = row
    effective_status = approval.status
    exp = ensure_utc(approval.expires_at)
    if effective_status == "pending" and exp is not None and utc_now() >= exp:
        effective_status = "expired"
    return PublicApprovalInfo(
        id=approval.id,
        original_filename=shared_file.original_filename,
        ip_address=approval.ip_address,
        browser_device=format_browser_device(approval.user_agent),
        status=effective_status,
        created_at=approval.created_at,
        expires_at=approval.expires_at,
    )


@router.post("/approval-decide/{decision_token}", response_model=ApprovalStatusResponse)
def decide_public_approval(
    decision_token: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Allow or deny a recipient download via the owner's email decision token."""
    row = (
        db.query(DownloadApproval, SharedFile)
        .join(SharedFile, DownloadApproval.file_id == SharedFile.id)
        .filter(DownloadApproval.decision_token == decision_token)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval link not found.")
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
            owner_id=shared_file.owner_id,
            event_type="APPROVAL_ALLOWED" if new_status == "allowed" else "APPROVAL_DENIED",
            timestamp=now,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            details=f"Owner chose '{new_status}' via email link for IP {approval.ip_address}",
        )
    )
    db.commit()
    return ApprovalStatusResponse(id=approval.id, status=approval.status, expires_at=approval.expires_at)


@router.get("/{token}", response_model=ShareInfoResponse)
def get_share_info(token: str, db: Session = Depends(get_db)):
    """Return non-sensitive metadata for a shared link without requiring login."""
    settings = get_settings()
    shared_file = (
        db.query(SharedFile).filter(SharedFile.download_token == token).first()
    )
    if not shared_file:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Download link not found.",
        )

    return ShareInfoResponse(
        original_filename=shared_file.original_filename,
        file_size=shared_file.file_size,
        content_type=shared_file.content_type,
        expires_at=shared_file.expires_at,
        one_time=shared_file.one_time,
        verification_mode=shared_file.verification_mode,
        status=shared_file.computed_status,
        failed_attempts=shared_file.failed_attempts,
        max_attempts=settings.MAX_FAILED_ATTEMPTS,
    )


@router.get("/{token}/approval/{approval_id}", response_model=ApprovalStatusResponse)
def get_approval_status(token: str, approval_id: str, db: Session = Depends(get_db)):
    """Poll approval status for a recipient waiting on owner Allow / Not Allow."""
    row = (
        db.query(DownloadApproval)
        .join(SharedFile, DownloadApproval.file_id == SharedFile.id)
        .filter(
            SharedFile.download_token == token,
            DownloadApproval.id == approval_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")
    effective_status = row.status
    exp = ensure_utc(row.expires_at)
    if effective_status == "pending" and exp is not None and utc_now() >= exp:
        effective_status = "expired"
    return ApprovalStatusResponse(id=row.id, status=effective_status, expires_at=row.expires_at)


@router.post("/{token}/download")
def download_shared_file(
    token: str,
    payload: ShareDownloadRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """
    Verify secret key (with rate limiting and 5-attempt lockout), evaluate risk score
    (triggering Email OTP if high), decrypt AES-256-GCM file, and stream plaintext.
    """
    settings = get_settings()
    client_ip = get_client_ip(request)
    user_agent = get_user_agent(request)

    allowed, retry_after = rate_limiter.check_and_record(
        f"{client_ip}:{token}",
        settings.RATE_LIMIT_REQUESTS,
        settings.RATE_LIMIT_WINDOW_SECONDS,
    )
    shared_file = (
        db.query(SharedFile).filter(SharedFile.download_token == token).first()
    )

    if not allowed:
        if shared_file:
            db.add(
                AuditLog(
                    file_id=shared_file.id,
                    owner_id=shared_file.owner_id,
                    event_type="RATE_LIMITED",
                    timestamp=utc_now(),
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details="Exceeded key verification rate limit",
                )
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many attempts. Please try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    if not shared_file:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Download link not found.",
        )

    _ensure_link_available(shared_file)

    owner = db.query(User).filter(User.id == shared_file.owner_id).first()
    if not owner:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File owner no longer exists.",
        )

    now = utc_now()

    # 1. Resolve decryption key (unwrapped automatically for key-less links, or verified for legacy links)
    if shared_file.wrapped_key:
        try:
            resolved_secret_key = unwrap_secret_key(
                shared_file.wrapped_key, settings.JWT_SECRET_KEY, shared_file.id
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to unwrap file encryption key.",
            ) from exc
    else:
        submitted_key = (payload.secret_key or "").strip()
        if not submitted_key or not verify_secret_key(submitted_key, shared_file.key_hash):
            shared_file.failed_attempts += 1
            db.add(
                AuditLog(
                    file_id=shared_file.id,
                    owner_id=shared_file.owner_id,
                    event_type="FAILED_KEY_ATTEMPT",
                    timestamp=now,
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details=f"Failed attempt {shared_file.failed_attempts}/{settings.MAX_FAILED_ATTEMPTS}",
                )
            )

            if shared_file.failed_attempts >= settings.MAX_FAILED_ATTEMPTS:
                shared_file.is_locked = True
                db.add(
                    AuditLog(
                        file_id=shared_file.id,
                        owner_id=shared_file.owner_id,
                        event_type="LINK_LOCKED",
                        timestamp=now,
                        ip_address=client_ip,
                        user_agent=user_agent,
                        details="Link locked after 5 failed verification attempts",
                    )
                )
                db.commit()
                background_tasks.add_task(
                    send_lockout_alert,
                    owner.email,
                    shared_file.original_filename,
                    client_ip,
                    user_agent,
                    settings.MAX_FAILED_ATTEMPTS,
                )
                return JSONResponse(
                    status_code=status.HTTP_423_LOCKED,
                    content={
                        "detail": "Maximum failed attempts reached. This link is now locked and the owner has been alerted."
                    },
                    background=background_tasks,
                )

            db.commit()
            remaining = settings.MAX_FAILED_ATTEMPTS - shared_file.failed_attempts
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Invalid secret key. {remaining} attempt(s) remaining before lockout.",
            )
        resolved_secret_key = submitted_key

    # 2. Verification policy: Owner Allow/Not Allow OR Email OTP (always or risk-based)
    used_approval: DownloadApproval | None = None
    if shared_file.verification_mode == "owner_approval":
        approval: DownloadApproval | None = None
        if payload.approval_id:
            approval = (
                db.query(DownloadApproval)
                .filter(
                    DownloadApproval.id == payload.approval_id,
                    DownloadApproval.file_id == shared_file.id,
                )
                .first()
            )
            if not approval:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Approval request not found.",
                )
            exp = ensure_utc(approval.expires_at)
            if exp is not None and now >= exp:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Approval request expired. Submit your secret key again to request access.",
                )
            if approval.status == "denied":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: the file owner did not allow this download.",
                )
            if approval.status == "used":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="This approval has already been used. Submit your secret key again.",
                )
            if approval.status == "pending":
                resp = ApprovalRequiredResponse(
                    approval_id=approval.id,
                    status="pending",
                    message="Waiting for the file owner to Allow or Not Allow this download.",
                    expires_at=approval.expires_at,
                )
                return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=resp.model_dump(mode="json"))
            used_approval = approval
        else:
            existing_allowed = (
                db.query(DownloadApproval)
                .filter(
                    DownloadApproval.file_id == shared_file.id,
                    DownloadApproval.ip_address == client_ip,
                    DownloadApproval.status == "allowed",
                )
                .order_by(DownloadApproval.created_at.desc())
                .first()
            )
            if (
                existing_allowed
                and ensure_utc(existing_allowed.expires_at)
                and now < ensure_utc(existing_allowed.expires_at)
            ):
                used_approval = existing_allowed
            else:
                existing_pending = (
                    db.query(DownloadApproval)
                    .filter(
                        DownloadApproval.file_id == shared_file.id,
                        DownloadApproval.ip_address == client_ip,
                        DownloadApproval.status == "pending",
                    )
                    .order_by(DownloadApproval.created_at.desc())
                    .first()
                )
                if (
                    existing_pending
                    and ensure_utc(existing_pending.expires_at)
                    and now < ensure_utc(existing_pending.expires_at)
                ):
                    resp = ApprovalRequiredResponse(
                        approval_id=existing_pending.id,
                        status="pending",
                        message="Waiting for the file owner to Allow or Not Allow this download.",
                        expires_at=existing_pending.expires_at,
                    )
                    return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=resp.model_dump(mode="json"))

                decision_token = generate_download_token()
                approval = DownloadApproval(
                    file_id=shared_file.id,
                    decision_token=decision_token,
                    ip_address=client_ip,
                    user_agent=user_agent,
                    status="pending",
                    expires_at=now + timedelta(minutes=30),
                )
                db.add(approval)
                db.add(
                    AuditLog(
                        file_id=shared_file.id,
                        owner_id=shared_file.owner_id,
                        event_type="APPROVAL_REQUESTED",
                        timestamp=now,
                        ip_address=client_ip,
                        user_agent=user_agent,
                        details="Waiting for owner Allow/Deny decision",
                    )
                )
                db.commit()
                db.refresh(approval)

                approval_url = f"{settings.resolved_frontend_url}/approve/{decision_token}"
                background_tasks.add_task(
                    send_approval_request_email,
                    owner.email,
                    shared_file.original_filename,
                    approval_url,
                    client_ip,
                    user_agent,
                )
                resp = ApprovalRequiredResponse(
                    approval_id=approval.id,
                    status="pending",
                    message="Approval request sent to the file owner. Waiting for Allow / Not Allow.",
                    expires_at=approval.expires_at,
                )
                return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=resp.model_dump(mode="json"))

    else:
        # Email OTP mode: always require 6-digit OTP verification via email before decryption
        risk = assess_download_risk(
            db=db,
            shared_file=shared_file,
            client_ip=client_ip,
            threshold=settings.RISK_OTP_THRESHOLD,
            now_utc=now,
        )
        otp_reasons = ["Email OTP verification required before download"]

        if shared_file.otp_to_owner or not shared_file.recipient_email:
            target_emails = [owner.email]
        else:
            target_emails = [e.strip() for e in shared_file.recipient_email.split(",") if e.strip()] or [owner.email]

        if not payload.otp_code:
            otp_code = generate_otp_code()
            challenge = OtpChallenge(
                file_id=shared_file.id,
                otp_hash=hash_otp(otp_code),
                sent_to_email=", ".join(target_emails)[:255],
                ip_address=client_ip,
                expires_at=now + timedelta(minutes=10),
            )
            db.add(challenge)
            db.add(
                AuditLog(
                    file_id=shared_file.id,
                    owner_id=shared_file.owner_id,
                    event_type="OTP_SENT",
                    timestamp=now,
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details=f"Sent 6-digit Email OTP to {', '.join(target_emails)}",
                )
            )
            db.commit()

            for target_email in target_emails:
                background_tasks.add_task(
                    send_otp_challenge_email,
                    target_email,
                    shared_file.original_filename,
                    otp_code,
                    risk.score,
                    client_ip,
                )

            otp_resp = OtpRequiredResponse(
                message="Enter the 6-digit verification code sent by email.",
                risk_score=risk.score,
                risk_reasons=otp_reasons,
                otp_sent_to=", ".join(_mask_email(e) for e in target_emails),
            )
            return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=otp_resp.model_dump())

        challenge = (
            db.query(OtpChallenge)
            .filter(
                OtpChallenge.file_id == shared_file.id,
                OtpChallenge.ip_address == client_ip,
                OtpChallenge.is_used == False,  # noqa: E712
            )
            .order_by(OtpChallenge.created_at.desc())
            .first()
        )
        if not challenge:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active OTP challenge found. Request a new code first.",
            )
        if now >= ensure_utc(challenge.expires_at):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OTP has expired. Request a new verification code.",
            )
        if challenge.attempts >= 5:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed OTP attempts. Please request a new code.",
            )
        if not verify_otp(payload.otp_code.strip(), challenge.otp_hash):
            challenge.attempts += 1
            shared_file.failed_attempts += 1
            db.add(
                AuditLog(
                    file_id=shared_file.id,
                    owner_id=shared_file.owner_id,
                    event_type="OTP_FAILED",
                    timestamp=now,
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details=f"Invalid OTP attempt ({shared_file.failed_attempts}/{settings.MAX_FAILED_ATTEMPTS})",
                )
            )
            if shared_file.failed_attempts >= settings.MAX_FAILED_ATTEMPTS:
                shared_file.is_locked = True
                db.add(
                    AuditLog(
                        file_id=shared_file.id,
                        owner_id=shared_file.owner_id,
                        event_type="LINK_LOCKED",
                        timestamp=now,
                        ip_address=client_ip,
                        user_agent=user_agent,
                        details="Link locked after 5 failed OTP attempts",
                    )
                )
                db.commit()
                background_tasks.add_task(
                    send_lockout_alert,
                    owner.email,
                    shared_file.original_filename,
                    client_ip,
                    user_agent,
                    settings.MAX_FAILED_ATTEMPTS,
                )
                return JSONResponse(
                    status_code=status.HTTP_423_LOCKED,
                    content={
                        "detail": "Maximum failed attempts reached. This link is now locked and the owner has been alerted."
                    },
                    background=background_tasks,
                )
            db.commit()
            remaining = settings.MAX_FAILED_ATTEMPTS - shared_file.failed_attempts
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Invalid OTP verification code. {remaining} attempt(s) remaining before lockout.",
            )

        challenge.is_used = True
        db.add(
            AuditLog(
                file_id=shared_file.id,
                owner_id=shared_file.owner_id,
                event_type="OTP_VERIFIED",
                timestamp=now,
                ip_address=client_ip,
                user_agent=user_agent,
                details="Email OTP verified",
            )
        )

    # 3. Decrypt encrypted file from disk and verify GCM tag
    storage_file = settings.storage_path / shared_file.stored_filename
    if not storage_file.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted file payload not found on server.",
        )

    ciphertext = storage_file.read_bytes()
    try:
        plaintext = decrypt_file_bytes(
            ciphertext=ciphertext,
            secret_key=resolved_secret_key,
            kdf_salt_b64=shared_file.kdf_salt,
            nonce_b64=shared_file.nonce,
            file_id=shared_file.id,
        )
    except InvalidTag as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="File integrity verification failed.",
        ) from exc

    # 4. Update download counters, write audit log, and notify owner
    if used_approval is not None:
        used_approval.status = "used"
    shared_file.download_count += 1
    shared_file.last_downloaded_at = now
    db.add(
        AuditLog(
            file_id=shared_file.id,
            owner_id=shared_file.owner_id,
            event_type="DOWNLOAD_SUCCESS",
            timestamp=now,
            ip_address=client_ip,
            user_agent=user_agent,
            details=f"Downloaded '{shared_file.original_filename}' (download #{shared_file.download_count})",
        )
    )
    db.commit()

    background_tasks.add_task(
        send_download_notification,
        owner.email,
        shared_file.original_filename,
        now,
        client_ip,
        user_agent,
    )

    quoted_name = quote(shared_file.original_filename)
    headers = {
        "Content-Disposition": (
            f'attachment; filename="{shared_file.original_filename}"; '
            f"filename*=UTF-8''{quoted_name}"
        ),
        "Content-Length": str(len(plaintext)),
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Pragma": "no-cache",
    }
    return StreamingResponse(
        io.BytesIO(plaintext),
        media_type=shared_file.content_type or "application/octet-stream",
        headers=headers,
    )
