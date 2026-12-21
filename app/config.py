"""Application configuration loaded from environment variables."""

import os
from dotenv import load_dotenv

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def is_production_env() -> bool:
    """Return True when running in a production deployment environment."""
    return (
        _env_bool("RENDER", False)
        or bool(os.environ.get("K_SERVICE"))
        or os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    )


class Config:
    """Central configuration for the Flask app."""

    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "")
    DATABASE_URL = os.environ.get("DATABASE_URL", "")
    AES_KEY_HEX = os.environ.get("AES_KEY_HEX", "")
    CAPABILITY_HMAC_KEY_HEX = os.environ.get("CAPABILITY_HMAC_KEY_HEX", "")
    TESTING = False
    WTF_CSRF_ENABLED = True

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MiB request body cap
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", default=is_production_env())
    PERMANENT_SESSION_LIFETIME = 3600

    @classmethod
    def get_aes_key(cls) -> bytes:
        """Return the 32-byte AES-256-GCM key."""
        key = bytes.fromhex(os.environ.get("AES_KEY_HEX", cls.AES_KEY_HEX))
        if len(key) != 32:
            raise ValueError("AES_KEY_HEX must decode to exactly 32 bytes (64 hex chars).")
        return key

    @classmethod
    def get_hmac_key(cls) -> bytes:
        """Return the separate 32-byte HMAC-SHA256 key for capability codes."""
        aes_hex = os.environ.get("AES_KEY_HEX", cls.AES_KEY_HEX)
        hmac_hex = os.environ.get("CAPABILITY_HMAC_KEY_HEX", cls.CAPABILITY_HMAC_KEY_HEX)
        key = bytes.fromhex(hmac_hex)
        if len(key) != 32:
            raise ValueError("CAPABILITY_HMAC_KEY_HEX must decode to exactly 32 bytes (64 hex chars).")
        if hmac_hex == aes_hex:
            raise ValueError("CAPABILITY_HMAC_KEY_HEX must be separate from AES_KEY_HEX.")
        return key
