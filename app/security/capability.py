"""Layer 2 protection: HMAC-SHA256 capability codes with 2-minute expiry and one-time nonces."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from app.config import Config
from app.db import get_connection
from app.queries import Q_CONSUME_NONCE, get_query


class CapabilityError(Exception):
    """Raised when a capability code is missing, altered, expired, mismatched, or reused."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def issue_capability(
    user_id: int,
    role: str,
    query_id: str,
    ttl_seconds: int = 120,
    key: bytes | None = None,
) -> str:
    """Issue a signed capability code valid for ttl_seconds (default 2 minutes)."""
    hmac_key = key if key is not None else Config.get_hmac_key()
    payload = {
        "user_id": user_id,
        "role": role,
        "query_id": query_id,
        "exp": int(time.time()) + ttl_seconds,
        "nonce": secrets.token_hex(16),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(hmac_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_and_consume_capability(
    token: str,
    expected_user_id: int,
    expected_role: str,
    expected_query_id: str,
    conn=None,
    key: bytes | None = None,
    now: float | None = None,
) -> dict:
    """Verify signature, user, role, query_id, expiry, and mark the one-time nonce as used."""
    if not token or "." not in token:
        raise CapabilityError("Missing or malformed capability code.")

    try:
        payload_b64, sig_b64 = token.split(".", 1)
        sig_bytes = _b64url_decode(sig_b64)
    except Exception as err:
        raise CapabilityError("Malformed capability code.") from err

    hmac_key = key if key is not None else Config.get_hmac_key()
    expected_sig = hmac.new(hmac_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig_bytes, expected_sig):
        raise CapabilityError("Invalid capability code signature.")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as err:
        raise CapabilityError("Invalid capability code payload.") from err

    if payload.get("user_id") != expected_user_id:
        raise CapabilityError("Capability user mismatch.")
    if payload.get("role") != expected_role:
        raise CapabilityError("Capability role mismatch.")
    if payload.get("query_id") != expected_query_id:
        raise CapabilityError("Capability query ID mismatch.")

    current_time = time.time() if now is None else now
    if int(payload.get("exp", 0)) < current_time:
        raise CapabilityError("Capability code has expired.")

    nonce = payload.get("nonce")
    if not nonce or not isinstance(nonce, str):
        raise CapabilityError("Capability code missing nonce.")

    # Record nonce in DB; ON CONFLICT DO NOTHING ensures one-time use.
    owns_conn = conn is None
    db_conn = get_connection() if owns_conn else conn
    try:
        with db_conn.cursor() as cur:
            cur.execute(get_query(Q_CONSUME_NONCE), (nonce,))
            consumed = cur.fetchone()
        if owns_conn:
            db_conn.commit()
    finally:
        if owns_conn:
            db_conn.close()

    if consumed is None:
        raise CapabilityError("Capability code has already been used.")

    return payload
