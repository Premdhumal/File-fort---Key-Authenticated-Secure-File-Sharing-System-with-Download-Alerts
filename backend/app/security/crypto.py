"""Cryptographic primitives: AES-256-GCM encryption, HKDF key derivation, and Argon2id verification."""

import base64
import secrets
from typing import Tuple

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_key_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
_HKDF_INFO = b"secure-file-share-aes-256-gcm-v1"


def generate_secret_key() -> str:
    """Generate a high-entropy URL-safe random secret key (192 bits)."""
    return secrets.token_urlsafe(24)


def generate_download_token() -> str:
    """Generate an unguessable URL-safe random download token (256 bits)."""
    return secrets.token_urlsafe(32)


def hash_secret_key(secret_key: str) -> str:
    """Return a salted Argon2id hash of the secret key for verification."""
    return _key_hasher.hash(secret_key)


def verify_secret_key(secret_key: str, key_hash: str) -> bool:
    """Verify a user-supplied secret key against the stored Argon2id hash."""
    try:
        return _key_hasher.verify(key_hash, secret_key)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def derive_aes_key(secret_key: str, kdf_salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the secret key and per-file salt using HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kdf_salt,
        info=_HKDF_INFO,
    )
    return hkdf.derive(secret_key.encode("utf-8"))


def encrypt_file_bytes(plaintext: bytes, secret_key: str, file_id: str) -> Tuple[bytes, str, str]:
    """
    Encrypt file bytes with AES-256-GCM using a key derived from `secret_key`.

    Returns:
        (ciphertext_with_tag, base64_kdf_salt, base64_nonce)
    """
    kdf_salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)  # 96-bit unique nonce per file (NIST SP 800-38D)
    aes_key = derive_aes_key(secret_key, kdf_salt)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, file_id.encode("utf-8"))
    return (
        ciphertext,
        base64.b64encode(kdf_salt).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_file_bytes(
    ciphertext: bytes,
    secret_key: str,
    kdf_salt_b64: str,
    nonce_b64: str,
    file_id: str,
) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext using the derived key, salt, nonce, and file_id AAD.

    Raises cryptography.exceptions.InvalidTag if key is invalid or ciphertext was tampered with.
    """
    kdf_salt = base64.b64decode(kdf_salt_b64.encode("ascii"))
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    aes_key = derive_aes_key(secret_key, kdf_salt)
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, file_id.encode("utf-8"))
