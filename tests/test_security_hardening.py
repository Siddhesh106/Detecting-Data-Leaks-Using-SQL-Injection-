"""Security hardening regression tests covering Phases 1-4."""

from pathlib import Path
from app import create_app
from app.routes.admin import excel_safe_cell


def test_security_headers_csp_nonce_hsts_and_sri(monkeypatch):
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-prod-secret-key-not-real")
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    resp = client.get("/login")
    assert resp.status_code == 200
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "'nonce-" in csp
    assert "script-src 'self' 'nonce-" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "form-action 'self'" in csp
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "geolocation=()" in resp.headers.get("Permissions-Policy", "")
    assert "max-age=31536000" in resp.headers.get("Strict-Transport-Security", "")
    # Unauthenticated login page does not fail without cache-control, authenticated pages must set no-store
    assert b'nonce="' in resp.data


def test_authenticated_responses_are_no_store_and_sri_present(monkeypatch):
    from tests.test_routes import _make_store, _patch_db

    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    with client.session_transaction() as sess:
        sess["user_id"] = 2
        sess["username"] = "analyst1"
        sess["role"] = "analyst"

    r_dash = client.get("/dashboard")
    assert r_dash.status_code == 200
    assert "no-store" in r_dash.headers.get("Cache-Control", "")
    assert b"integrity=\"sha384-vsrfeLOOY6KuIYKDlmVH5UiBmgIdB1oEf7p01YgWHuqmOHfZr374+odEv96n9tNC\"" in r_dash.data

    r_rep = client.get("/reports")
    assert r_rep.status_code == 200
    assert b"integrity=\"sha384-vsrfeLOOY6KuIYKDlmVH5UiBmgIdB1oEf7p01YgWHuqmOHfZr374+odEv96n9tNC\"" in r_rep.data


def test_payload_size_limit_413():
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "MAX_CONTENT_LENGTH": 256})
    client = app.test_client()
    resp = client.post("/login", data={"username": "a", "password": "x" * 1024})
    assert resp.status_code == 413


def test_overlong_password_rejected_without_hashing_dos():
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()
    resp = client.post("/login", data={"username": "alice", "password": "p" * 200})
    assert resp.status_code == 400
    resp_reg = client.post("/register", data={"username": "alice_long", "password": "p" * 200})
    assert resp_reg.status_code == 400


def test_session_marked_permanent_on_register_and_login(monkeypatch):
    from tests.test_auth_crypto import _FakeConn

    store = {"users": {}}
    monkeypatch.setenv("AES_KEY_HEX", "22" * 32)
    monkeypatch.setenv("CAPABILITY_HMAC_KEY_HEX", "33" * 32)
    monkeypatch.setattr("app.routes.auth.get_connection", lambda: _FakeConn(store))

    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()
    r = client.post("/register", data={"username": "perm_user", "password": "StrongPassword123"})
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert sess.permanent is True


def test_excel_safe_cell_blocks_leading_whitespace_formulas():
    assert excel_safe_cell(" =1+1") == "' =1+1"
    assert excel_safe_cell("\n=cmd") == "'\n=cmd"
    assert excel_safe_cell("\t@SUM(A1)") == "'\t@SUM(A1)"


def test_rls_migration_and_schema_harden_all_tables():
    root = Path(__file__).resolve().parent.parent
    schema = (root / "sql" / "schema.sql").read_text(encoding="utf-8")
    rls = (root / "sql" / "migrations" / "002_rls_hardening.sql").read_text(encoding="utf-8")

    for table in ("users", "products", "used_nonces", "security_events", "security_alerts"):
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in schema
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in rls

    assert "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon" in rls
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM authenticated" in rls
    assert "USING (is_canary = FALSE)" in rls
    assert "NOBYPASSRLS" in rls
