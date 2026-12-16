"""Tests comparing the local-only vulnerable demo against the protected Flask app."""

from app import create_app
from scripts.compare_before_after import run_vulnerable_search


class _CompareFakeCursor:
    def __init__(self):
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def execute(self, query, params=()):
        q = " ".join(query.split())
        if "SELECT id, username, role, is_active FROM users WHERE id" in q:
            self._result = {"id": 1, "username": "viewer1", "role": "viewer", "is_active": True}
        elif "INSERT INTO security_events" in q:
            self._result = None
        elif "COUNT(*) AS block_count" in q:
            self._result = {"block_count": 1}

    def fetchone(self):
        return self._result

    def fetchall(self):
        return self._result or []


class _CompareFakeConn:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def cursor(self):
        return _CompareFakeCursor()

    def commit(self):
        pass

    def close(self):
        pass


def test_before_after_same_attack(monkeypatch):
    attack = "' OR 1=1 --"

    # Before (deliberately vulnerable local demo): leaks all rows including fake canary
    leaked = run_vulnerable_search(attack)
    assert len(leaked) == 3
    assert any(row[3] == 1 for row in leaked)

    # After (protected Flask app): blocks with 400 and leaks 0 rows
    monkeypatch.setattr("app.routes.auth.get_connection", lambda: _CompareFakeConn())
    monkeypatch.setattr("app.routes.user.get_connection", lambda: _CompareFakeConn())
    monkeypatch.setattr("app.security.detector.get_connection", lambda: _CompareFakeConn())

    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "viewer1"
        sess["role"] = "viewer"

    resp = client.get(f"/dashboard?q={attack}")
    assert resp.status_code == 400
    assert b"USB-C Hub" not in resp.data
    assert b"CANARY" not in resp.data
