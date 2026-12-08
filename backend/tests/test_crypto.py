"""Unit tests for AES-256-GCM encryption/decryption, unique nonces, and Argon2id key verification."""

from cryptography.exceptions import InvalidTag
import pytest

from app.security.auth import hash_password, verify_password
from app.security.crypto import (
    decrypt_file_bytes,
    encrypt_file_bytes,
    generate_download_token,
    generate_secret_key,
    hash_secret_key,
    verify_secret_key,
)


def test_aes_256_gcm_roundtrip():
    plaintext = b"Top secret financial report \x00\x01\x02 binary payload!"
    secret_key = generate_secret_key()
    file_id = "file-uuid-1234"

    ciphertext, salt_b64, nonce_b64 = encrypt_file_bytes(plaintext, secret_key, file_id)

    assert ciphertext != plaintext
    assert len(ciphertext) == len(plaintext) + 16  # 128-bit GCM auth tag

    decrypted = decrypt_file_bytes(ciphertext, secret_key, salt_b64, nonce_b64, file_id)
    assert decrypted == plaintext


def test_unique_nonce_and_salt_per_encryption():
    plaintext = b"Identical content"
    secret_key = generate_secret_key()
    file_id = "file-uuid-same"

    c1, s1, n1 = encrypt_file_bytes(plaintext, secret_key, file_id)
    c2, s2, n2 = encrypt_file_bytes(plaintext, secret_key, file_id)

    assert n1 != n2
    assert s1 != s2
    assert c1 != c2


def test_decrypt_fails_with_wrong_key():
    plaintext = b"Confidential data"
    key = generate_secret_key()
    wrong_key = generate_secret_key()
    ciphertext, salt_b64, nonce_b64 = encrypt_file_bytes(plaintext, key, "fid-1")

    with pytest.raises(InvalidTag):
        decrypt_file_bytes(ciphertext, wrong_key, salt_b64, nonce_b64, "fid-1")


def test_decrypt_fails_on_tampered_ciphertext_or_file_id():
    plaintext = b"Integrity matters"
    key = generate_secret_key()
    ciphertext, salt_b64, nonce_b64 = encrypt_file_bytes(plaintext, key, "fid-original")

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF

    with pytest.raises(InvalidTag):
        decrypt_file_bytes(bytes(tampered), key, salt_b64, nonce_b64, "fid-original")

    # Wrong associated data (file_id) must also fail GCM authentication
    with pytest.raises(InvalidTag):
        decrypt_file_bytes(ciphertext, key, salt_b64, nonce_b64, "fid-other")


def test_argon2_secret_key_hashing_and_verification():
    key = generate_secret_key()
    hashed = hash_secret_key(key)

    assert key not in hashed
    assert hashed.startswith("$argon2")
    assert verify_secret_key(key, hashed) is True
    assert verify_secret_key(key + "x", hashed) is False
    assert verify_secret_key("wrong", hashed) is False


def test_tokens_are_unique_and_high_entropy():
    tokens = {generate_download_token() for _ in range(50)}
    keys = {generate_secret_key() for _ in range(50)}
    assert len(tokens) == 50
    assert len(keys) == 50
    assert all(len(t) >= 40 for t in tokens)
    assert all(len(k) >= 30 for k in keys)


def test_bcrypt_password_hashing():
    pw = "CorrectHorseBatteryStaple!99"
    hashed = hash_password(pw)
    assert pw not in hashed
    assert hashed.startswith("$2")
    assert verify_password(pw, hashed) is True
    assert verify_password("wrong-password", hashed) is False
