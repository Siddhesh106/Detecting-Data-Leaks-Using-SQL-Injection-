"""Analyst & Admin routes: detection logs, reports + Excel-safe CSV, user management, and demo."""

import csv
from datetime import datetime, timedelta, timezone
import io
import logging
import re
from flask import (
    Blueprint,
    Response,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from app.db import get_connection
from app.queries import (
    Q_CREATE_USER,
    Q_EVENT_COUNTS_BY_TYPE,
    Q_FILTER_SECURITY_EVENTS,
    Q_GET_SECURITY_ALERTS,
    Q_GET_SECURITY_EVENTS,
    Q_LIST_USERS,
    Q_SEARCH_PRODUCTS,
    Q_SET_USER_ACTIVE,
    Q_UPDATE_USER_ROLE,
    get_query,
)
from app.routes.auth import roles_required
from app.security.capability import (
    CapabilityError,
    issue_capability,
    verify_and_consume_capability,
)
from app.security.crypto import hash_password
from app.security.detector import log_security_event, validate_input

admin_bp = Blueprint("admin", __name__)
logger = logging.getLogger(__name__)

ALLOWED_ROLES = ("viewer", "analyst", "admin")
RISK_LEVELS = ("Low", "Medium", "High")
EVENT_TYPES = (
    "tautology",
    "union_select",
    "stacked_query",
    "comment_sequence",
    "time_delay",
    "capability_failure",
    "validation_error",
    "role_change",
    "account_disabled",
    "account_enabled",
    "account_created",
    "other",
)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def excel_safe_cell(value: object) -> str:
    """Neutralize CSV formula injection so cells are safe to open in Excel."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n")
    if text and (
        text[0] in ("=", "+", "-", "@", "\t", "\r", "\n")
        or (stripped and stripped[0] in ("=", "+", "-", "@"))
    ):
        return "'" + text
    return text


def _parse_dt(val) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str):
        text = val.strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                dt = datetime.fromisoformat(text) if fmt is None else datetime.strptime(text, fmt)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _parse_report_filters():
    """Validate and normalize report filter parameters."""
    start_date = (request.args.get("start_date") or "").strip()
    end_date = (request.args.get("end_date") or "").strip()
    event_type = (request.args.get("event_type") or "").strip()
    risk_level = (request.args.get("risk_level") or "").strip()

    s_date = start_date if _DATE_RE.fullmatch(start_date) else None
    e_date = end_date if _DATE_RE.fullmatch(end_date) else None
    e_type = event_type if event_type in EVENT_TYPES else None
    r_level = risk_level if risk_level in RISK_LEVELS else None
    return s_date, e_date, e_type, r_level


def _enrich_event(e: dict, alert_ips: set[str]) -> dict:
    etype = e.get("event_type") or "other"
    reason = e.get("reason") or ""
    risk_reason = e.get("risk_reason") or ""
    risk_level = e.get("risk_level") or "Low"
    ip_addr = e.get("ip_address") or "-"
    is_layer2 = "capability" in etype.lower() or "capability" in reason.lower()
    caught_by = "Layer 2" if is_layer2 else "Layer 1"
    result = "Alert raised" if (risk_level == "High" or ip_addr in alert_ips) else "Blocked"
    return {
        "id": e.get("id"),
        "event_time": e.get("event_time"),
        "username": e.get("username") or "-",
        "ip_address": ip_addr,
        "endpoint": e.get("endpoint") or "-",
        "event_type": etype,
        "risk_level": risk_level,
        "risk_reason": risk_reason,
        "reason": reason,
        "result": result,
        "caught_by": caught_by,
        "rule": etype.replace("_", " ").title(),
        "input_received": reason,
        "what_happened": risk_reason or reason,
    }


def _render_logs():
    uid = session["user_id"]
    role = session["role"]
    alerts_list = []
    events_list = []

    date_range = (request.args.get("date_range") or "all").strip()
    if date_range not in ("all", "today", "7d", "30d", "custom"):
        date_range = "all"
    start_date = (request.args.get("start_date") or "").strip()
    end_date = (request.args.get("end_date") or "").strip()
    s_date = start_date if _DATE_RE.fullmatch(start_date) else ""
    e_date = end_date if _DATE_RE.fullmatch(end_date) else ""
    selected_type = (request.args.get("event_type") or "").strip()
    if selected_type not in EVENT_TYPES:
        selected_type = ""
    selected_risk = (request.args.get("risk_level") or "").strip()
    if selected_risk not in RISK_LEVELS:
        selected_risk = ""
    q_text = (request.args.get("q") or "").strip()[:100]

    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    try:
        events_cap = issue_capability(uid, role, Q_GET_SECURITY_EVENTS)
        alerts_cap = issue_capability(uid, role, Q_GET_SECURITY_ALERTS)

        with get_connection() as conn:
            verify_and_consume_capability(alerts_cap, uid, role, Q_GET_SECURITY_ALERTS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_GET_SECURITY_ALERTS))
                alerts_list = cur.fetchall()

            verify_and_consume_capability(events_cap, uid, role, Q_GET_SECURITY_EVENTS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_GET_SECURITY_EVENTS))
                events_list = cur.fetchall()
            conn.commit()
    except Exception as err:
        logger.exception("Failed to load security events: %s", err)
        flash("Could not load detection logs.", "error")

    alert_ips = {a.get("ip_address") for a in alerts_list if a.get("ip_address")}
    now = datetime.now(timezone.utc)

    filtered = []
    for raw in events_list:
        ev = _enrich_event(raw, alert_ips)
        if selected_type and ev["event_type"] != selected_type:
            continue
        if selected_risk and ev["risk_level"] != selected_risk:
            continue
        if q_text:
            needle = q_text.lower()
            if needle not in ev["ip_address"].lower() and needle not in ev["endpoint"].lower():
                continue
        if date_range != "all":
            dt = _parse_dt(ev["event_time"])
            if dt is not None:
                if date_range == "today" and dt.date() != now.date():
                    continue
                if date_range == "7d" and dt < now - timedelta(days=7):
                    continue
                if date_range == "30d" and dt < now - timedelta(days=30):
                    continue
                if date_range == "custom":
                    if s_date and dt.date().isoformat() < s_date:
                        continue
                    if e_date and dt.date().isoformat() > e_date:
                        continue
        filtered.append(ev)

    per_page = 8
    total_events = len(filtered)
    total_pages = max(1, (total_events + per_page - 1) // per_page)
    if page > total_pages:
        page = total_pages
    start_idx = (page - 1) * per_page
    page_events = filtered[start_idx : start_idx + per_page]
    showing_start = start_idx + 1 if total_events > 0 else 0
    showing_end = min(start_idx + len(page_events), total_events)

    return render_template(
        "admin_events.html",
        alerts=alerts_list,
        events=page_events,
        total_events=total_events,
        showing_start=showing_start,
        showing_end=showing_end,
        page=page,
        total_pages=total_pages,
        has_prev=page > 1,
        has_next=page < total_pages,
        event_types=EVENT_TYPES,
        risk_levels=RISK_LEVELS,
        date_range=date_range,
        start_date=s_date,
        end_date=e_date,
        selected_type=selected_type,
        selected_risk=selected_risk,
        q_text=q_text,
    )


@admin_bp.route("/admin/events", methods=["GET"])
@roles_required("analyst", "admin")
def events():
    return _render_logs()


@admin_bp.route("/logs", methods=["GET"])
@roles_required("analyst", "admin")
def logs():
    return _render_logs()


def _render_reports():
    uid = session["user_id"]
    role = session["role"]
    s_date, e_date, e_type, r_level = _parse_report_filters()
    params = (s_date, s_date, e_date, e_date, e_type, e_type)

    rows = []
    counts = []
    alerts_list = []
    total_count = 0
    max_type_count = 1

    try:
        filter_cap = issue_capability(uid, role, Q_FILTER_SECURITY_EVENTS)
        counts_cap = issue_capability(uid, role, Q_EVENT_COUNTS_BY_TYPE)
        alerts_cap = issue_capability(uid, role, Q_GET_SECURITY_ALERTS)

        with get_connection() as conn:
            verify_and_consume_capability(filter_cap, uid, role, Q_FILTER_SECURITY_EVENTS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_FILTER_SECURITY_EVENTS), params)
                rows = cur.fetchall()

            verify_and_consume_capability(counts_cap, uid, role, Q_EVENT_COUNTS_BY_TYPE, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_EVENT_COUNTS_BY_TYPE), params)
                counts = cur.fetchall()

            verify_and_consume_capability(alerts_cap, uid, role, Q_GET_SECURITY_ALERTS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_GET_SECURITY_ALERTS))
                alerts_list = cur.fetchall()
            conn.commit()
    except Exception as err:
        logger.exception("Failed to load reports: %s", err)
        flash("Could not generate report.", "error")

    if r_level:
        rows = [r for r in rows if (r.get("risk_level") or "Low") == r_level]
        type_map: dict[str, int] = {}
        for r in rows:
            et = r.get("event_type") or "other"
            type_map[et] = type_map.get(et, 0) + 1
        counts = [{"event_type": k, "total": v} for k, v in sorted(type_map.items(), key=lambda x: (-x[1], x[0]))]

    total_count = sum(c["total"] for c in counts) if counts else len(rows)
    if counts:
        max_type_count = max(c["total"] for c in counts) or 1

    high_risk_count = sum(1 for r in rows if (r.get("risk_level") or "") == "High")
    unique_ips = len({r.get("ip_address") for r in rows if r.get("ip_address")})
    alerts_raised = len(alerts_list)

    # Detections per day for line chart
    day_counts: dict[str, int] = {}
    for r in rows:
        dt = _parse_dt(r.get("event_time"))
        day_key = dt.date().isoformat() if dt else "Unknown"
        day_counts[day_key] = day_counts.get(day_key, 0) + 1
    sorted_days = sorted(day_counts.items(), key=lambda x: x[0])
    daily_labels = [d for d, _ in sorted_days]
    daily_counts = [c for _, c in sorted_days]

    return render_template(
        "admin_reports.html",
        rows=rows,
        counts=counts,
        total_count=total_count,
        max_type_count=max_type_count,
        high_risk_count=high_risk_count,
        unique_ips=unique_ips,
        alerts_raised=alerts_raised,
        daily_labels=daily_labels,
        daily_counts=daily_counts,
        event_types=EVENT_TYPES,
        risk_levels=RISK_LEVELS,
        start_date=s_date or "",
        end_date=e_date or "",
        selected_type=e_type or "",
        selected_risk=r_level or "",
    )


@admin_bp.route("/admin/reports", methods=["GET"])
@roles_required("analyst", "admin")
def reports():
    return _render_reports()


@admin_bp.route("/reports", methods=["GET"])
@roles_required("analyst", "admin")
def reports_alias():
    return _render_reports()


def _export_reports_csv():
    uid = session["user_id"]
    role = session["role"]
    s_date, e_date, e_type, r_level = _parse_report_filters()
    params = (s_date, s_date, e_date, e_date, e_type, e_type)

    rows = []
    try:
        filter_cap = issue_capability(uid, role, Q_FILTER_SECURITY_EVENTS)
        with get_connection() as conn:
            verify_and_consume_capability(filter_cap, uid, role, Q_FILTER_SECURITY_EVENTS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_FILTER_SECURITY_EVENTS), params)
                rows = cur.fetchall()
            conn.commit()
    except Exception as err:
        logger.exception("Failed to export CSV report: %s", err)
        return (
            render_template("error.html", title="500 Server Error", message="Could not export CSV."),
            500,
        )

    if r_level:
        rows = [r for r in rows if (r.get("risk_level") or "Low") == r_level]

    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Excel compatibility
    writer = csv.writer(buf)
    writer.writerow(["ID", "Time", "IP Address", "Username", "Endpoint", "Type", "Risk Level", "Risk Reason", "Reason"])
    for r in rows:
        writer.writerow(
            [
                excel_safe_cell(r.get("id")),
                excel_safe_cell(r.get("event_time")),
                excel_safe_cell(r.get("ip_address")),
                excel_safe_cell(r.get("username") or ""),
                excel_safe_cell(r.get("endpoint")),
                excel_safe_cell(r.get("event_type")),
                excel_safe_cell(r.get("risk_level") or "Low"),
                excel_safe_cell(r.get("risk_reason") or ""),
                excel_safe_cell(r.get("reason")),
            ]
        )

    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=security_report.csv"},
    )


@admin_bp.route("/admin/reports/csv", methods=["GET"])
@roles_required("analyst", "admin")
def reports_csv():
    return _export_reports_csv()


@admin_bp.route("/reports/csv", methods=["GET"])
@roles_required("analyst", "admin")
def reports_csv_alias():
    return _export_reports_csv()


def _render_users_list():
    uid = session["user_id"]
    role = session["role"]
    users = []

    try:
        list_cap = issue_capability(uid, role, Q_LIST_USERS)
        with get_connection() as conn:
            verify_and_consume_capability(list_cap, uid, role, Q_LIST_USERS, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_LIST_USERS))
                users = cur.fetchall()
            conn.commit()
    except Exception as err:
        logger.exception("Failed to list users: %s", err)
        flash("Could not load user list.", "error")

    return render_template("admin_users.html", users=users, allowed_roles=ALLOWED_ROLES)


@admin_bp.route("/admin/users", methods=["GET"])
@roles_required("admin")
def users_list():
    return _render_users_list()


@admin_bp.route("/users", methods=["GET"])
@roles_required("admin")
def users_alias():
    return _render_users_list()


@admin_bp.route("/admin/users/create", methods=["POST"])
@roles_required("admin")
def create_user():
    actor_id = session["user_id"]
    actor_name = session["username"]
    actor_role = session["role"]
    ip = request.remote_addr or "unknown"

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    new_role = (request.form.get("role") or "viewer").strip()

    ok, _reason = validate_input(username, "username", max_len=50, allow_empty=False)
    if not ok or len(username) < 3 or not username.replace("_", "").isalnum():
        flash("Username must be 3-50 alphanumeric or underscore characters.", "error")
        return redirect(url_for("admin.users_list"))
    if len(password) < 8 or len(password) > 128:
        flash("Password must be between 8 and 128 characters.", "error")
        return redirect(url_for("admin.users_list"))
    if new_role not in ALLOWED_ROLES:
        flash("Invalid role selected.", "error")
        return redirect(url_for("admin.users_list"))

    pw_hash = hash_password(password)
    try:
        create_cap = issue_capability(actor_id, actor_role, Q_CREATE_USER)
        with get_connection() as conn:
            verify_and_consume_capability(create_cap, actor_id, actor_role, Q_CREATE_USER, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_CREATE_USER), (username, pw_hash, new_role))
                created = cur.fetchone()
            log_security_event(
                ip,
                actor_name,
                "/admin/users/create",
                f"Admin {actor_name} created account '{created['username']}' with role '{new_role}'.",
                event_type="account_created",
                conn=conn,
            )
            conn.commit()
        flash(f"Created account '{username}' ({new_role}).", "success")
    except Exception as err:
        if getattr(err, "sqlstate", None) == "23505" or type(err).__name__ == "UniqueViolation":
            flash("Username is already taken.", "error")
        else:
            logger.exception("Admin user creation failed: %s", err)
            flash("Could not create user.", "error")

    return redirect(url_for("admin.users_list"))


@admin_bp.route("/admin/users/<int:target_id>/role", methods=["POST"])
@roles_required("admin")
def change_user_role(target_id: int):
    actor_id = session["user_id"]
    actor_name = session["username"]
    actor_role = session["role"]
    ip = request.remote_addr or "unknown"
    new_role = (request.form.get("role") or "").strip()

    if new_role not in ALLOWED_ROLES:
        flash("Invalid role.", "error")
        return redirect(url_for("admin.users_list"))

    if target_id == actor_id and new_role != "admin":
        flash("You cannot demote your own account.", "error")
        return redirect(url_for("admin.users_list"))

    try:
        cap = issue_capability(actor_id, actor_role, Q_UPDATE_USER_ROLE)
        with get_connection() as conn:
            verify_and_consume_capability(cap, actor_id, actor_role, Q_UPDATE_USER_ROLE, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_UPDATE_USER_ROLE), (new_role, target_id))
                updated = cur.fetchone()
            if not updated:
                conn.commit()
                return render_template("error.html", title="404 Not Found", message="Account not found."), 404
            log_security_event(
                ip,
                actor_name,
                f"/admin/users/{target_id}/role",
                f"Admin {actor_name} changed role of '{updated['username']}' to '{new_role}'.",
                event_type="role_change",
                conn=conn,
            )
            conn.commit()
        flash("User role updated.", "success")
    except Exception as err:
        logger.exception("Role update failed: %s", err)
        flash("Could not update role.", "error")

    return redirect(url_for("admin.users_list"))


@admin_bp.route("/admin/users/<int:target_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_user_active(target_id: int):
    actor_id = session["user_id"]
    actor_name = session["username"]
    actor_role = session["role"]
    ip = request.remote_addr or "unknown"
    raw_active = request.form.get("is_active")
    if raw_active not in ("0", "1"):
        flash("Invalid account status requested.", "error")
        return redirect(url_for("admin.users_list"))
    new_active = raw_active == "1"

    if target_id == actor_id and not new_active:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users_list"))

    try:
        cap = issue_capability(actor_id, actor_role, Q_SET_USER_ACTIVE)
        with get_connection() as conn:
            verify_and_consume_capability(cap, actor_id, actor_role, Q_SET_USER_ACTIVE, conn=conn)
            with conn.cursor() as cur:
                cur.execute(get_query(Q_SET_USER_ACTIVE), (new_active, target_id))
                updated = cur.fetchone()
            if not updated:
                conn.commit()
                return render_template("error.html", title="404 Not Found", message="Account not found."), 404
            ev_type = "account_enabled" if new_active else "account_disabled"
            action_word = "enabled" if new_active else "disabled"
            log_security_event(
                ip,
                actor_name,
                f"/admin/users/{target_id}/toggle",
                f"Admin {actor_name} {action_word} account '{updated['username']}'.",
                event_type=ev_type,
                conn=conn,
            )
            conn.commit()
        flash("Account status updated.", "success")
    except Exception as err:
        logger.exception("Account toggle failed: %s", err)
        flash("Could not update account status.", "error")

    return redirect(url_for("admin.users_list"))


def _handle_demo():
    uid = session["user_id"]
    username = session.get("username") or "admin"
    role = session["role"]

    if request.method == "GET" or request.form.get("mode") == "issue":
        fresh_token = issue_capability(uid, role, Q_SEARCH_PRODUCTS)
        return render_template(
            "admin_demo.html",
            fresh_token=fresh_token,
            submitted_token=fresh_token,
            token_user=username,
            token_query_id=Q_SEARCH_PRODUCTS,
            nonce_status="Unused",
            result_ok=None,
            result_message=None,
            tested_mode=None,
        )

    submitted_token = (request.form.get("cap_token") or "").strip()
    mode = request.form.get("mode") or "unchanged"
    token_to_test = submitted_token

    if mode == "altered" and len(token_to_test) > 2:
        flipped = "A" if token_to_test[0] != "A" else "B"
        token_to_test = flipped + token_to_test[1:]
    elif mode == "expired":
        token_to_test = issue_capability(uid, role, Q_SEARCH_PRODUCTS, ttl_seconds=-10)

    result_ok = False
    result_message = ""
    nonce_status = "Unused"
    status_code = 200

    try:
        with get_connection() as conn:
            if mode == "reused":
                verify_and_consume_capability(
                    token_to_test, uid, role, Q_SEARCH_PRODUCTS, conn=conn
                )
                conn.commit()
                nonce_status = "Consumed (replay rejected)"
                verify_and_consume_capability(
                    token_to_test, uid, role, Q_SEARCH_PRODUCTS, conn=conn
                )
            else:
                payload = verify_and_consume_capability(
                    token_to_test, uid, role, Q_SEARCH_PRODUCTS, conn=conn
                )
                conn.commit()
                result_ok = True
                nonce_status = "Consumed"
                result_message = (
                    f"ALLOWED ({mode}): Signature valid, query_id={payload['query_id']}, "
                    f"nonce={payload['nonce']} consumed."
                )
    except CapabilityError as err:
        result_ok = False
        if mode != "reused":
            nonce_status = "Rejected"
        result_message = f"REJECTED ({mode}): {err}"
        status_code = 403
    except Exception as err:
        logger.exception("Capability demo error: %s", err)
        result_ok = False
        nonce_status = "Error"
        result_message = "REJECTED: Verification failed."
        status_code = 500

    fresh_token = issue_capability(uid, role, Q_SEARCH_PRODUCTS)
    return (
        render_template(
            "admin_demo.html",
            fresh_token=fresh_token,
            submitted_token=token_to_test,
            token_user=username,
            token_query_id=Q_SEARCH_PRODUCTS,
            nonce_status=nonce_status,
            result_ok=result_ok,
            result_message=result_message,
            tested_mode=mode,
        ),
        status_code,
    )


@admin_bp.route("/admin/demo", methods=["GET", "POST"])
@roles_required("admin")
def demo():
    return _handle_demo()


@admin_bp.route("/demo", methods=["GET", "POST"])
@roles_required("admin")
def demo_alias():
    return _handle_demo()
