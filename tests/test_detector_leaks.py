"""Phase 4 tests: Layer 1 SQLi detection, O'Brien allowance, password exemption, and leak alerts."""

import pytest
from app import create_app
from app.security.detector import (
    check_results_for_leaks,
    compute_risk_score,
    detect_sqli,
    log_security_event,
    validate_input,
)


@pytest.mark.parametrize(
    "payload",
    [
        "' OR 1=1 --",
        "' OR 'a'='a'",
        "admin'--",
        "1 UNION SELECT username, password_hash FROM users",
        "test; DROP TABLE users;",
        "test'; SELECT pg_sleep(5); --",
        "1; WAITFOR DELAY '0:0:5'",
        "/* comment */ SELECT 1",
    ],
)
def test_sqli_patterns_detected(payload):
    assert detect_sqli(payload) is not None


@pytest.mark.parametrize(
    "safe_text",
    [
        "O'Brien",
        "12 O'Brien Street, Apt #4",
        "D'Angelo's USB-C Hub",
        "Wireless Mouse - 2.4GHz",
        "+1-555-0199",
    ],
)
def test_ordinary_text_including_obrien_passes(safe_text):
    assert detect_sqli(safe_text) is None
    ok, reason = validate_input(safe_text, "text", max_len=200)
    assert ok is True
    assert reason is None


class _EventCursor:
    def __init__(self, store):
        self.store = store
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def execute(self, query, params=()):
        q = " ".join(query.split())
        if q.startswith("INSERT INTO security_events"):
            ip, user, endpoint, event_type, risk_level, risk_reason, reason = params
            self.store["events"].append(
                {
                    "ip": ip,
                    "user": user,
                    "endpoint": endpoint,
                    "type": event_type,
                    "risk_level": risk_level,
                    "risk_reason": risk_reason,
                    "reason": reason,
                }
            )
        elif "COUNT(*) AS block_count" in q:
            ip = params[0]
            cnt = sum(1 for e in self.store["events"] if e["ip"] == ip)
            self._result = {"block_count": cnt}
        elif q.startswith("INSERT INTO security_alerts"):
            alert_type, ip, user, details = params
            self.store["alerts"].append(
                {"type": alert_type, "ip": ip, "user": user, "details": details}
            )

    def fetchone(self):
        return self._result


class _EventConn:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def cursor(self):
        return _EventCursor(self.store)

    def commit(self):
        pass

    def close(self):
        pass


def test_5_blocks_in_10_minutes_raises_alert():
    store = {"events": [], "alerts": []}
    conn = _EventConn(store)

    for i in range(4):
        log_security_event("203.0.113.10", "attacker", "/dashboard", f"attempt {i}", conn=conn)
    assert len(store["alerts"]) == 0

    # 5th blocked request from same IP raises HIGH_BLOCK_RATE alert
    log_security_event("203.0.113.10", "attacker", "/dashboard", "attempt 5", conn=conn)
    assert len(store["alerts"]) == 1
    assert store["alerts"][0]["type"] == "HIGH_BLOCK_RATE"


def test_over_50_rows_raises_alert():
    store = {"events": [], "alerts": []}
    conn = _EventConn(store)
    rows = [{"id": i, "is_canary": False} for i in range(51)]

    safe, reason = check_results_for_leaks(rows, "127.0.0.1", "alice", "/dashboard", conn=conn)
    assert safe is False
    assert "51 rows" in reason
    assert store["alerts"][0]["type"] == "EXCESSIVE_ROWS"


def test_canary_record_raises_alert():
    store = {"events": [], "alerts": []}
    conn = _EventConn(store)
    rows = [
        {"id": 1, "name": "USB-C Hub", "is_canary": False},
        {"id": 7, "name": "CANARY-INTERNAL-RECORD-991", "is_canary": True},
    ]

    safe, reason = check_results_for_leaks(rows, "127.0.0.1", "alice", "/dashboard", conn=conn)
    assert safe is False
    assert "Canary" in reason
    assert store["alerts"][0]["type"] == "CANARY_RECORD_LEAK"


def test_password_exempt_from_sqli_pattern_detection(monkeypatch):
    """A password containing SQL-like symbols must still work for register/login."""
    store = {"users": {}, "events": [], "alerts": []}

    class _FakeUserCursor(_EventCursor):
        def execute(self, query, params=()):
            q = " ".join(query.split())
            if q.startswith("INSERT INTO users"):
                username, pw_hash, role = params
                self.store["users"][username] = {
                    "id": 1,
                    "username": username,
                    "password_hash": pw_hash,
                    "role": role,
                }
                self._result = {"id": 1, "username": username, "role": role}
            elif "FROM users WHERE username" in q:
                self._result = self.store["users"].get(params[0])
            else:
                super().execute(query, params)

    class _FakeUserConn(_EventConn):
        def cursor(self):
            return _FakeUserCursor(self.store)

    monkeypatch.setattr("app.routes.auth.get_connection", lambda: _FakeUserConn(store))
    monkeypatch.setattr("app.security.detector.get_connection", lambda: _FakeUserConn(store))

    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    # Password with SQLi-like characters must NOT be blocked
    resp = client.post(
        "/register",
        data={"username": "bob_safe", "password": "MyPass' OR 1=1 --!"},
    )
    assert resp.status_code == 302
    assert len(store["events"]) == 0


def test_risk_scores_high_medium_low():
    lvl, rsn = compute_risk_score("union_select")
    assert lvl == "High" and "UNION SELECT" in rsn

    lvl, _ = compute_risk_score("stacked_query")
    assert lvl == "High"

    lvl, _ = compute_risk_score("time_delay")
    assert lvl == "High"

    lvl, _ = compute_risk_score("tautology")
    assert lvl == "Medium"

    lvl, _ = compute_risk_score("capability_failure")
    assert lvl == "Medium"

    lvl, _ = compute_risk_score("validation_error")
    assert lvl == "Low"

    lvl, _ = compute_risk_score("role_change")
    assert lvl == "Low"
