"""Phase 3 tests: Layer 2 HMAC-SHA256 capability codes."""

import time
import pytest
from app import create_app
from app.queries import Q_SEARCH_PRODUCTS, Q_UPDATE_USER_PROFILE
from app.security.capability import (
    CapabilityError,
    issue_capability,
    verify_and_consume_capability,
)


class _NonceCursor:
    def __init__(self, used_nonces: set[str]):
        self.used_nonces = used_nonces
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def execute(self, query, params=()):
        if "INSERT INTO used_nonces" in query:
            nonce = params[0]
            if nonce in self.used_nonces:
                self._result = None
            else:
                self.used_nonces.add(nonce)
                self._result = {"nonce": nonce}

    def fetchone(self):
        return self._result


class _NonceConn:
    def __init__(self, used_nonces: set[str]):
        self.used_nonces = used_nonces

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def cursor(self):
        return _NonceCursor(self.used_nonces)

    def commit(self):
        pass

    def close(self):
        pass


def test_capability_valid_then_reused_rejected():
    key = bytes.fromhex("44" * 32)
    used = set()
    conn = _NonceConn(used)

    token = issue_capability(user_id=7, role="user", query_id=Q_SEARCH_PRODUCTS, key=key)
    payload = verify_and_consume_capability(
        token, expected_user_id=7, expected_role="user", expected_query_id=Q_SEARCH_PRODUCTS, conn=conn, key=key
    )
    assert payload["user_id"] == 7
    assert payload["query_id"] == Q_SEARCH_PRODUCTS

    # Reusing the same token must be rejected
    with pytest.raises(CapabilityError, match="already been used"):
        verify_and_consume_capability(
            token, expected_user_id=7, expected_role="user", expected_query_id=Q_SEARCH_PRODUCTS, conn=conn, key=key
        )


def test_capability_altered_rejected():
    key = bytes.fromhex("44" * 32)
    conn = _NonceConn(set())
    token = issue_capability(user_id=7, role="user", query_id=Q_SEARCH_PRODUCTS, key=key)

    payload_b64, sig_b64 = token.split(".", 1)
    flipped_char = "A" if payload_b64[0] != "A" else "B"
    altered = flipped_char + payload_b64[1:] + "." + sig_b64

    with pytest.raises(CapabilityError, match="signature"):
        verify_and_consume_capability(
            altered, expected_user_id=7, expected_role="user", expected_query_id=Q_SEARCH_PRODUCTS, conn=conn, key=key
        )


def test_capability_expired_rejected():
    key = bytes.fromhex("44" * 32)
    conn = _NonceConn(set())
    token = issue_capability(user_id=7, role="user", query_id=Q_SEARCH_PRODUCTS, ttl_seconds=120, key=key)

    future = time.time() + 125
    with pytest.raises(CapabilityError, match="expired"):
        verify_and_consume_capability(
            token,
            expected_user_id=7,
            expected_role="user",
            expected_query_id=Q_SEARCH_PRODUCTS,
            conn=conn,
            key=key,
            now=future,
        )


def test_capability_user_role_query_mismatch_rejected():
    key = bytes.fromhex("44" * 32)
    conn = _NonceConn(set())
    token = issue_capability(user_id=7, role="user", query_id=Q_SEARCH_PRODUCTS, key=key)

    with pytest.raises(CapabilityError, match="user mismatch"):
        verify_and_consume_capability(
            token, expected_user_id=8, expected_role="user", expected_query_id=Q_SEARCH_PRODUCTS, conn=conn, key=key
        )
    with pytest.raises(CapabilityError, match="role mismatch"):
        verify_and_consume_capability(
            token, expected_user_id=7, expected_role="admin", expected_query_id=Q_SEARCH_PRODUCTS, conn=conn, key=key
        )
    with pytest.raises(CapabilityError, match="query ID mismatch"):
        verify_and_consume_capability(
            token, expected_user_id=7, expected_role="user", expected_query_id=Q_UPDATE_USER_PROFILE, conn=conn, key=key
        )
