"""Input validation, filename sanitization, file type checks, and size enforcement."""

from pathlib import Path
import re
from typing import Tuple

from fastapi import HTTPException, UploadFile, status

# Block potentially dangerous executable/script formats
BLOCKED_EXTENSIONS = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".msp",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".scr",
    ".pif",
    ".dll",
    ".sys",
    ".drv",
    ".cpl",
    ".hta",
    ".jar",
    ".sh",
    ".bash",
    ".reg",
}

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


def sanitize_filename(raw_filename: str | None) -> str:
    """Strip path traversal components and unsafe characters from an uploaded filename."""
    if not raw_filename:
        return "unnamed_file"
    # Handle both POSIX and Windows separators regardless of server OS
    base = raw_filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip(". ")
    if not cleaned:
        cleaned = "unnamed_file"
    if len(cleaned) > 200:
        stem = Path(cleaned).stem[:160]
        suffix = Path(cleaned).suffix[:30]
        cleaned = f"{stem}{suffix}"
    return cleaned


def validate_file_type(filename: str) -> None:
    """Reject blocked executable or script extensions."""
    suffixes = [s.lower() for s in Path(filename).suffixes]
    for ext in suffixes:
        if ext in BLOCKED_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File type '{ext}' is blocked for security reasons.",
            )


async def read_validated_upload(
    upload: UploadFile, max_bytes: int
) -> Tuple[str, str, bytes]:
    """
    Validate filename/extension and read upload bytes up to `max_bytes`.

    Returns:
        (sanitized_filename, content_type, file_bytes)
    """
    filename = sanitize_filename(upload.filename)
    validate_file_type(filename)

    chunks = []
    total = 0
    chunk_size = 1024 * 1024  # 1 MiB

    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds the maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            )
        chunks.append(chunk)

    if total == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    content_type = upload.content_type or "application/octet-stream"
    return filename, content_type, b"".join(chunks)
