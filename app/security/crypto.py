"""Password hashing (Argon2id) and field encryption (AES-256-GCM)."""

import os
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import Config

# Argon2id is the default type in argon2-cffi's PasswordHasher.
_password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id."""
    if not password:
        raise ValueError("Password cannot be empty.")
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    if not password_hash or not password:
        return False
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def encrypt_field(plaintext: str, key: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt a string with AES-256-GCM using a fresh 12-byte random nonce."""
    aes_key = key if key is not None else Config.get_aes_key()
    nonce = os.urandom(12)  # 96-bit random nonce, unique per encryption
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce, ciphertext


def decrypt_field(
    nonce: bytes | None,
    ciphertext: bytes | None,
    key: bytes | None = None,
) -> str:
    """Decrypt an AES-256-GCM field, returning '' if unset."""
    if not nonce or not ciphertext:
        return ""
    aes_key = key if key is not None else Config.get_aes_key()
    plaintext_bytes = AESGCM(aes_key).decrypt(bytes(nonce), bytes(ciphertext), None)
    return plaintext_bytes.decode("utf-8")
