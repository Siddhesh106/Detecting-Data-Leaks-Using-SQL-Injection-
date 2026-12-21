"""Phase 5 + RBAC & Reports tests."""

import pytest
from app import create_app
from app.queries import Q_SEARCH_PRODUCTS
from app.routes.admin import excel_safe_cell
from app.security.capability import issue_capability


class _RBACFakeCursor:
    def __init__(self, store):
        self.store = store
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def execute(self, query, params=()):
        q = " ".join(query.split())
        if "INSERT INTO used_nonces" in q:
            nonce = params[0]
            if nonce in self.store["nonces"]:
                self._result = None
            else:
                self.store["nonces"].add(nonce)
                self._result = {"nonce": nonce}
        elif "SELECT id, username, role, is_active FROM users WHERE id" in q:
            uid = params[0]
            self._result = next((u for u in self.store["users"].values() if u["id"] == uid), None)
        elif "FROM users WHERE id" in q:
            uid = params[0]
            self._result = next((u for u in self.store["users"].values() if u["id"] == uid), None)
        elif "FROM users ORDER BY id" in q:
            self._result = list(self.store["users"].values())
        elif q.startswith("INSERT INTO users"):
            username, pw_hash, role = params
            uid = max((u["id"] for u in self.store["users"].values()), default=0) + 1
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
        elif q.startswith("UPDATE users SET role"):
            new_role, uid = params
            for u in self.store["users"].values():
                if u["id"] == uid:
                    u["role"] = new_role
                    self._result = u
                    break
        elif q.startswith("UPDATE users SET is_active"):
            active, uid = params
            for u in self.store["users"].values():
                if u["id"] == uid:
                    u["is_active"] = active
                    self._result = u
                    break
        elif q.startswith("UPDATE users SET phone_nonce"):
            p_n, p_c, a_n, a_c, uid = params
            for u in self.store["users"].values():
                if u["id"] == uid:
                    u["phone_nonce"] = p_n
                    u["phone_cipher"] = p_c
                    u["address_nonce"] = a_n
                    u["address_cipher"] = a_c
                    self._result = u
                    break
        elif "FROM products" in q:
            self._result = [
                {"id": 1, "name": "USB-C Hub", "category": "Accessories", "price_cents": 2999, "description": "Adapter", "is_canary": False}
            ]
        elif q.startswith("INSERT INTO security_events"):
            ip, user, endpoint, event_type, risk_level, risk_reason, reason = params
            self.store["events"].append(
                {
                    "id": len(self.store["events"]) + 1,
                    "event_time": "2026-12-14 12:00:00",
                    "ip_address": ip,
                    "username": user,
                    "endpoint": endpoint,
                    "event_type": event_type,
                    "risk_level": risk_level,
                    "risk_reason": risk_reason,
                    "reason": reason,
                }
            )
        elif "COUNT(*) AS block_count" in q:
            self._result = {"block_count": 1}
        elif "FROM security_alerts" in q:
            self._result = self.store["alerts"]
        elif "SELECT event_type, COUNT(*) AS total" in q:
            e_type = params[4]
            counts = {}
            for e in self.store["events"]:
                if e_type and e["event_type"] != e_type:
                    continue
                counts[e["event_type"]] = counts.get(e["event_type"], 0) + 1
            self._result = [{"event_type": k, "total": v} for k, v in counts.items()]
        elif "FROM security_events" in q:
            if len(params) == 6:
                e_type = params[4]
                self._result = [
                    e for e in self.store["events"] if not e_type or e["event_type"] == e_type
                ]
            else:
                self._result = self.store["events"]

    def fetchone(self):
        return self._result

    def fetchall(self):
        return self._result or []


class _RBACFakeConn:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def cursor(self):
        return _RBACFakeCursor(self.store)

    def commit(self):
        pass

    def close(self):
        pass


def _make_store():
    return {
        "nonces": set(),
        "users": {
            "viewer1": {"id": 1, "username": "viewer1", "role": "viewer", "is_active": True, "phone_nonce": None, "phone_cipher": None, "address_nonce": None, "address_cipher": None},
            "analyst1": {"id": 2, "username": "analyst1", "role": "analyst", "is_active": True, "phone_nonce": None, "phone_cipher": None, "address_nonce": None, "address_cipher": None},
            "admin1": {"id": 3, "username": "admin1", "role": "admin", "is_active": True, "phone_nonce": None, "phone_cipher": None, "address_nonce": None, "address_cipher": None},
        },
        "alerts": [
            {
                "alert_time": "2026-12-14 12:00:00",
                "alert_type": "HIGH_BLOCK_RATE",
                "ip_address": "203.0.113.10",
                "username": "attacker",
                "details": "5 blocked requests in 10 minutes",
            }
        ],
        "events": [
            {
                "id": 1,
                "event_time": "2026-12-14 11:59:00",
                "ip_address": "203.0.113.10",
                "username": "attacker",
                "endpoint": "/dashboard",
                "event_type": "tautology",
                "risk_level": "Medium",
                "risk_reason": "Authentication or filter bypass attempt (tautology).",
                "reason": "=1+1 SQLi pattern detected (tautology)",
            }
        ],
    }


def _patch_db(monkeypatch, store):
    monkeypatch.setenv("AES_KEY_HEX", "11" * 32)
    monkeypatch.setenv("CAPABILITY_HMAC_KEY_HEX", "22" * 32)
    monkeypatch.setattr("app.routes.auth.get_connection", lambda: _RBACFakeConn(store))
    monkeypatch.setattr("app.routes.user.get_connection", lambda: _RBACFakeConn(store))
    monkeypatch.setattr("app.routes.admin.get_connection", lambda: _RBACFakeConn(store))
    monkeypatch.setattr("app.security.detector.get_connection", lambda: _RBACFakeConn(store))


def test_rbac_matrix_direct_urls(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    # 1. Viewer: /dashboard allowed, analyst/admin URLs return 403
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "viewer1"
        sess["role"] = "viewer"

    assert client.get("/dashboard").status_code == 200
    assert client.get("/admin/events").status_code == 403
    assert client.get("/admin/reports").status_code == 403
    assert client.get("/admin/reports/csv").status_code == 403
    assert client.get("/admin/users").status_code == 403
    assert client.post("/admin/users/create", data={"username": "x", "password": "Password123", "role": "admin"}).status_code == 403
    assert client.post("/admin/users/1/role", data={"role": "admin"}).status_code == 403
    assert client.post("/admin/users/1/toggle", data={"is_active": "0"}).status_code == 403
    assert client.get("/admin/demo").status_code == 403

    # 2. Security Analyst: /dashboard, /admin/events, /admin/reports(+csv) allowed; user mgmt & demo return 403
    with client.session_transaction() as sess:
        sess["user_id"] = 2
        sess["username"] = "analyst1"
        sess["role"] = "analyst"

    assert client.get("/dashboard").status_code == 200
    assert client.get("/admin/events").status_code == 200
    assert client.get("/admin/reports").status_code == 200
    assert client.get("/admin/reports/csv").status_code == 200
    assert client.get("/admin/users").status_code == 403
    assert client.post("/admin/users/create", data={"username": "x", "password": "Password123", "role": "admin"}).status_code == 403
    assert client.post("/admin/users/1/role", data={"role": "admin"}).status_code == 403
    assert client.post("/admin/users/1/toggle", data={"is_active": "0"}).status_code == 403
    assert client.get("/admin/demo").status_code == 403

    # 3. Admin: all pages allowed
    with client.session_transaction() as sess:
        sess["user_id"] = 3
        sess["username"] = "admin1"
        sess["role"] = "admin"

    assert client.get("/dashboard").status_code == 200
    assert client.get("/admin/events").status_code == 200
    assert client.get("/admin/reports").status_code == 200
    assert client.get("/admin/reports/csv").status_code == 200
    assert client.get("/admin/users").status_code == 200
    assert client.get("/admin/demo").status_code == 200


def test_registration_always_assigns_viewer_role(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    resp = client.post(
        "/register",
        data={"username": "sneaky_user", "password": "StrongPassword123", "role": "admin"},
    )
    assert resp.status_code == 302
    assert store["users"]["sneaky_user"]["role"] == "viewer"


def test_role_change_and_disable_take_effect_on_next_request_and_are_logged(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})

    viewer_client = app.test_client()
    admin_client = app.test_client()

    with viewer_client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "viewer1"
        sess["role"] = "viewer"

    with admin_client.session_transaction() as sess:
        sess["user_id"] = 3
        sess["username"] = "admin1"
        sess["role"] = "admin"

    # Viewer initially blocked from /admin/reports
    assert viewer_client.get("/admin/reports").status_code == 403

    # Admin promotes viewer1 -> analyst
    r_role = admin_client.post("/admin/users/1/role", data={"role": "analyst"})
    assert r_role.status_code == 302
    assert any(e["event_type"] == "role_change" for e in store["events"])

    # Takes effect on viewer1's very next request without re-logging in
    assert viewer_client.get("/admin/reports").status_code == 200

    # Admin disables viewer1
    r_dis = admin_client.post("/admin/users/1/toggle", data={"is_active": "0"})
    assert r_dis.status_code == 302
    assert any(e["event_type"] == "account_disabled" for e in store["events"])

    # Disabled account is immediately kicked out on next request
    r_next = viewer_client.get("/dashboard")
    assert r_next.status_code == 302
    assert "/login" in r_next.location


def test_reports_filter_and_excel_safe_csv(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    with client.session_transaction() as sess:
        sess["user_id"] = 2
        sess["username"] = "analyst1"
        sess["role"] = "analyst"

    r_rep = client.get("/admin/reports?event_type=tautology")
    assert r_rep.status_code == 200
    assert b"Summary (Total: 1)" in r_rep.data
    assert b"Medium" in r_rep.data

    r_csv = client.get("/admin/reports/csv?event_type=tautology")
    assert r_csv.status_code == 200
    assert r_csv.mimetype == "text/csv"
    body = r_csv.data.decode("utf-8")
    assert body.startswith("\ufeffID,Time,IP Address")
    assert "Risk Level,Risk Reason,Reason" in body
    # Leading '=' in reason must be escaped with a single quote for Excel safety
    assert "'=1+1 SQLi pattern detected (tautology)" in body

    assert excel_safe_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert excel_safe_cell("+123") == "'+123"
    assert excel_safe_cell("-123") == "'-123"
    assert excel_safe_cell("@cmd") == "'@cmd"
    assert excel_safe_cell("normal") == "normal"


def test_admin_demo_flow(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    with client.session_transaction() as sess:
        sess["user_id"] = 3
        sess["username"] = "admin1"
        sess["role"] = "admin"

    tok1 = issue_capability(3, "admin", Q_SEARCH_PRODUCTS)
    assert client.post("/admin/demo", data={"cap_token": tok1, "mode": "unchanged"}).status_code == 200

    tok2 = issue_capability(3, "admin", Q_SEARCH_PRODUCTS)
    assert client.post("/admin/demo", data={"cap_token": tok2, "mode": "altered"}).status_code == 403

    tok3 = issue_capability(3, "admin", Q_SEARCH_PRODUCTS)
    assert client.post("/admin/demo", data={"cap_token": tok3, "mode": "reused"}).status_code == 403

    tok4 = issue_capability(3, "admin", Q_SEARCH_PRODUCTS)
    assert client.post("/demo", data={"cap_token": tok4, "mode": "expired"}).status_code == 403


def test_ui_routes_sidebar_rbac_and_login_copy(monkeypatch):
    store = _make_store()
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()

    # Login screen wording and generic error
    r_login = client.get("/login")
    assert r_login.status_code == 200
    assert b"Use the account your administrator created for you." in r_login.data
    r_fail = client.post("/login", data={"username": "nobody", "password": "wrong"})
    assert r_fail.status_code == 401
    assert b"Username or password is incorrect" in r_fail.data

    # Viewer: sees Profile & Product search, blocked from /logs, /reports, /demo, /users
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "viewer1"
        sess["role"] = "viewer"

    r_prof = client.get("/profile")
    assert r_prof.status_code == 200
    assert b"Security overview" not in r_prof.data
    assert client.get("/products").status_code == 200
    assert client.get("/logs").status_code == 403
    assert client.get("/reports").status_code == 403
    assert client.get("/demo").status_code == 403
    assert client.get("/users").status_code == 403

    # Analyst: sees Security overview on /dashboard, /logs, /reports; blocked from /demo, /users
    with client.session_transaction() as sess:
        sess["user_id"] = 2
        sess["username"] = "analyst1"
        sess["role"] = "analyst"

    r_ov = client.get("/dashboard")
    assert r_ov.status_code == 200
    assert b"Both protection layers active" in r_ov.data
    assert b"Capability code demo" not in r_ov.data
    assert client.get("/logs").status_code == 200
    assert client.get("/reports").status_code == 200
    assert client.get("/demo").status_code == 403
    assert client.get("/users").status_code == 403

    # Admin: all screens accessible
    with client.session_transaction() as sess:
        sess["user_id"] = 3
        sess["username"] = "admin1"
        sess["role"] = "admin"

    assert client.get("/demo").status_code == 200
    assert client.get("/users").status_code == 200


def test_idor_mass_assignment_and_admin_self_demotion_blocked(monkeypatch):
    from app.queries import Q_UPDATE_USER_PROFILE

    store = _make_store()
    store["users"]["viewer2"] = {
        "id": 4,
        "username": "viewer2",
        "role": "viewer",
        "is_active": True,
        "phone_nonce": None,
        "phone_cipher": None,
        "address_nonce": None,
        "address_cipher": None,
    }
    _patch_db(monkeypatch, store)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    viewer1 = app.test_client()
    viewer2 = app.test_client()
    admin = app.test_client()

    with viewer1.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "viewer1"
        sess["role"] = "viewer"

    with viewer2.session_transaction() as sess:
        sess["user_id"] = 4
        sess["username"] = "viewer2"
        sess["role"] = "viewer"

    with admin.session_transaction() as sess:
        sess["user_id"] = 3
        sess["username"] = "admin1"
        sess["role"] = "admin"

    # Mass assignment attempt on /profile cannot change role or target viewer2 (id=4)
    tok_v1 = issue_capability(1, "viewer", Q_UPDATE_USER_PROFILE)
    r_prof = viewer1.post(
        "/profile",
        data={
            "phone": "555-1111",
            "address": "10 Main St",
            "cap_token": tok_v1,
            "user_id": "4",
            "id": "4",
            "role": "admin",
        },
    )
    assert r_prof.status_code == 302
    assert store["users"]["viewer1"]["role"] == "viewer"
    assert store["users"]["viewer1"]["phone_cipher"] is not None
    assert store["users"]["viewer2"]["phone_cipher"] is None

    # Cross-user capability token (viewer1's token submitted by viewer2) must be rejected with 403
    tok_v1_again = issue_capability(1, "viewer", Q_UPDATE_USER_PROFILE)
    r_cross = viewer2.post(
        "/profile",
        data={"phone": "555-9999", "address": "99 Bad St", "cap_token": tok_v1_again},
    )
    assert r_cross.status_code == 403
    assert store["users"]["viewer2"]["phone_cipher"] is None

    # Admin cannot demote their own account
    r_demote = admin.post("/admin/users/3/role", data={"role": "viewer"})
    assert r_demote.status_code == 302
    assert store["users"]["admin1"]["role"] == "admin"

    # Nonexistent target user ID returns 404 without leaking details
    assert admin.post("/admin/users/9999/role", data={"role": "analyst"}).status_code == 404
    assert admin.post("/admin/users/9999/toggle", data={"is_active": "0"}).status_code == 404
