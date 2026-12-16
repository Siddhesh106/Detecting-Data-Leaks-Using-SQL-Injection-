"""Phase 2 tests: Argon2id, AES-256-GCM encryption, auth routes, and profile/search."""

from cryptography.exceptions import InvalidTag
import pytest
from app import create_app
from app.security.crypto import decrypt_field, encrypt_field, hash_password, verify_password


def test_argon2id_hash_and_verify():
    pw = "CorrectHorseBatteryStaple!"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, pw) is True
    assert verify_password(hashed, "wrong-password") is False


def test_aes_256_gcm_unique_nonces_and_tamper_detection():
    key = bytes.fromhex("11" * 32)
    n1, c1 = encrypt_field("555-0100", key=key)
    n2, c2 = encrypt_field("555-0100", key=key)

    assert len(n1) == 12
    assert len(n2) == 12
    assert n1 != n2  # New random nonce every encryption
    assert c1 != c2
    assert decrypt_field(n1, c1, key=key) == "555-0100"
    assert decrypt_field(n2, c2, key=key) == "555-0100"

    # Tampered ciphertext must fail authentication tag check
    tampered = bytes([c1[0] ^ 0xFF]) + c1[1:]
    with pytest.raises(InvalidTag):
        decrypt_field(n1, tampered, key=key)


class _FakeCursor:
    def __init__(self, store):
        self.store = store
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def execute(self, query, params=()):
        q = " ".join(query.split())
        if q.startswith("INSERT INTO users"):
            username, pw_hash, role = params
            uid = len(self.store["users"]) + 1
            row = {
                "id": uid,
                "username": username,
                "password_hash": pw_hash,
                "role": role,
                "is_active": True,
                "phone_nonce": None,
                "phone_cipher": None,
                "address_nonce": None,
                "address_cipher": None,
            }
            self.store["users"][username] = row
            self._result = {"id": uid, "username": username, "role": role, "is_active": True}
        elif "FROM users WHERE username" in q:
            self._result = self.store["users"].get(params[0])
        elif "FROM users WHERE id" in q:
            uid = params[0]
            self._result = next((u for u in self.store["users"].values() if u["id"] == uid), None)
        elif q.startswith("UPDATE users"):
            p_n, p_c, a_n, a_c, uid = params
            for u in self.store["users"].values():
                if u["id"] == uid:
                    u["phone_nonce"] = p_n
                    u["phone_cipher"] = p_c
                    u["address_nonce"] = a_n
                    u["address_cipher"] = a_c
            self._result = None
        elif "FROM products" in q:
            self._result = [
                {"id": 1, "name": "USB-C Hub", "category": "Accessories", "price_cents": 2999, "description": "Adapter", "is_canary": False}
            ]
        elif "INSERT INTO used_nonces" in q:
            nonces = self.store.setdefault("nonces", set())
            nonce = params[0]
            if nonce in nonces:
                self._result = None
            else:
                nonces.add(nonce)
                self._result = {"nonce": nonce}
        elif q.startswith("INSERT INTO security_events"):
            self.store.setdefault("events", []).append(params)
        elif "COUNT(*) AS block_count" in q:
            self._result = {"block_count": len(self.store.get("events", []))}

    def fetchone(self):
        return self._result

    def fetchall(self):
        return self._result or []


class _FakeConn:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def cursor(self):
        return _FakeCursor(self.store)

    def commit(self):
        pass

    def close(self):
        pass


def test_register_login_profile_encryption_and_logout(monkeypatch):
    store = {"users": {}}
    aes_hex = "22" * 32
    hmac_hex = "33" * 32
    monkeypatch.setenv("AES_KEY_HEX", aes_hex)
    monkeypatch.setenv("CAPABILITY_HMAC_KEY_HEX", hmac_hex)
    monkeypatch.setattr("app.routes.auth.get_connection", lambda: _FakeConn(store))
    monkeypatch.setattr("app.routes.user.get_connection", lambda: _FakeConn(store))
    monkeypatch.setattr("app.security.detector.get_connection", lambda: _FakeConn(store))

    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    # Register
    resp = client.post("/register", data={"username": "alice_1", "password": "SuperSecretPassword123"})
    assert resp.status_code == 302
    assert "/dashboard" in resp.location

    # Password stored as Argon2id hash, never plaintext
    saved = store["users"]["alice_1"]
    assert saved["password_hash"].startswith("$argon2id$")
    assert "SuperSecretPassword123" not in saved["password_hash"]

    # Fetch dashboard to get a capability token for /profile
    from app.queries import Q_UPDATE_USER_PROFILE
    from app.security.capability import issue_capability
    cap_token = issue_capability(user_id=saved["id"], role="viewer", query_id=Q_UPDATE_USER_PROFILE)

    # Update profile (phone + address) with capability token
    resp = client.post(
        "/profile",
        data={"phone": "555-1234", "address": "42 Campus Rd", "cap_token": cap_token},
    )
    assert resp.status_code == 302

    # Reusing the same capability token must be rejected with 403
    resp_reuse = client.post(
        "/profile",
        data={"phone": "555-9999", "address": "99 Evil Rd", "cap_token": cap_token},
    )
    assert resp_reuse.status_code == 403

    # Stored phone/address are encrypted bytes, not readable plaintext
    assert saved["phone_cipher"] is not None
    assert b"555-1234" not in saved["phone_cipher"]
    assert b"42 Campus Rd" not in saved["address_cipher"]

    # Dashboard decrypts them and lists products
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert b"555-1234" in resp.data
    assert b"42 Campus Rd" in resp.data
    assert b"USB-C Hub" in resp.data

    # Logout & re-login
    resp = client.post("/logout")
    assert resp.status_code == 302
    resp = client.get("/dashboard")
    assert resp.status_code == 302  # redirected to /login

    resp = client.post("/login", data={"username": "alice_1", "password": "SuperSecretPassword123"})
    assert resp.status_code == 302
    assert "/dashboard" in resp.location
