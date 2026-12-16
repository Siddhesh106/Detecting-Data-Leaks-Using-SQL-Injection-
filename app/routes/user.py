"""User routes: encrypted profile, product search, and role-aware dashboard."""

from datetime import datetime, timedelta, timezone
import logging
import re
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from app.db import get_connection
from app.queries import (
    Q_GET_SECURITY_ALERTS,
    Q_GET_SECURITY_EVENTS,
    Q_GET_USER_BY_ID,
    Q_SEARCH_PRODUCTS,
    Q_UPDATE_USER_PROFILE,
    get_query,
)
from app.routes.auth import login_required
from app.security.capability import (
    CapabilityError,
    issue_capability,
    verify_and_consume_capability,
)
from app.security.crypto import decrypt_field, encrypt_field
from app.security.detector import (
    check_results_for_leaks,
    log_security_event,
    validate_input,
)

user_bp = Blueprint("user", __name__)
logger = logging.getLogger(__name__)

_PHONE_PATTERN = re.compile(r"^[0-9+\-()\s]{0,30}$")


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


def _build_overview_context(events: list[dict], alerts: list[dict]) -> dict:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)

    events_24h = []
    for e in events:
        dt = _parse_dt(e.get("event_time"))
        if dt is None or dt >= cutoff:
            events_24h.append((e, dt))

    alerts_24h = []
    for a in alerts:
        dt = _parse_dt(a.get("alert_time"))
        if dt is None or dt >= cutoff:
            alerts_24h.append(a)

    blocked_attempts = len(events_24h)
    high_risk_events = sum(1 for e, _ in events_24h if (e.get("risk_level") or "").lower() == "high")
    open_alerts = len(alerts_24h)
    requests_inspected = blocked_attempts + open_alerts

    # Hourly buckets for the last 24 hours
    hour_starts = [(now - timedelta(hours=23 - i)).replace(minute=0, second=0, microsecond=0) for i in range(24)]
    hour_labels = [h.strftime("%H:00") for h in hour_starts]
    hour_map = {h: 0 for h in hour_starts}
    for _e, dt in events_24h:
        if dt is not None:
            bucket = dt.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
            if bucket in hour_map:
                hour_map[bucket] += 1
    hourly_counts = [hour_map[h] for h in hour_starts]
    max_hour_val = max(hourly_counts) if hourly_counts else 0
    peak_hour_idx = hourly_counts.index(max_hour_val) if max_hour_val > 0 else -1

    # Most targeted pages
    page_counts: dict[str, int] = {}
    for e, _ in events_24h:
        ep = e.get("endpoint") or "/"
        page_counts[ep] = page_counts.get(ep, 0) + 1
    sorted_pages = sorted(page_counts.items(), key=lambda x: (-x[1], x[0]))[:6]
    max_page_count = sorted_pages[0][1] if sorted_pages else 1
    top_pages = [
        {
            "endpoint": ep,
            "count": cnt,
            "pct": round((cnt * 100) / max_page_count, 1),
        }
        for ep, cnt in sorted_pages
    ]

    # Recent alerts normalized
    recent_alerts = []
    for a in alerts_24h[:8]:
        atype = a.get("alert_type") or "ALERT"
        risk = "High" if atype in ("CANARY_LEAK", "EXCESSIVE_ROWS", "HIGH_BLOCK_RATE") else "Medium"
        recent_alerts.append(
            {
                "time": a.get("alert_time"),
                "alert_type": atype,
                "page": a.get("details") or "-",
                "ip_address": a.get("ip_address") or "-",
                "risk": risk,
                "status": "Open",
            }
        )

    return {
        "last_updated": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "requests_inspected": requests_inspected,
        "blocked_attempts": blocked_attempts,
        "high_risk_events": high_risk_events,
        "open_alerts": open_alerts,
        "hourly_labels": hour_labels,
        "hourly_counts": hourly_counts,
        "peak_hour_idx": peak_hour_idx,
        "top_pages": top_pages,
        "recent_alerts": recent_alerts,
    }


def _load_profile_and_products(uid: int, role: str, username: str, ip: str, search_term: str):
    phone = ""
    address = ""
    products = []
    profile_read_cap = issue_capability(uid, role, Q_GET_USER_BY_ID)
    search_cap = issue_capability(uid, role, Q_SEARCH_PRODUCTS)

    with get_connection() as conn:
        verify_and_consume_capability(profile_read_cap, uid, role, Q_GET_USER_BY_ID, conn=conn)
        with conn.cursor() as cur:
            cur.execute(get_query(Q_GET_USER_BY_ID), (uid,))
            user = cur.fetchone()
            if user:
                phone = decrypt_field(user["phone_nonce"], user["phone_cipher"])
                address = decrypt_field(user["address_nonce"], user["address_cipher"])

        verify_and_consume_capability(search_cap, uid, role, Q_SEARCH_PRODUCTS, conn=conn)
        like_term = f"%{search_term}%"
        with conn.cursor() as cur:
            cur.execute(get_query(Q_SEARCH_PRODUCTS), (like_term, like_term, like_term))
            products = cur.fetchall()

        safe, leak_reason = check_results_for_leaks(products, ip, username, "/dashboard", conn=conn)
        conn.commit()
        if not safe:
            logger.warning("Leak check blocked response for user=%s: %s", username, leak_reason)
            return None, None, None, False
    return phone, address, products, True


@user_bp.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    uid = session["user_id"]
    username = session.get("username") or ""
    role = session["role"]
    ip = request.remote_addr or "unknown"

    if role in ("analyst", "admin"):
        events_list = []
        alerts_list = []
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
        except CapabilityError as err:
            logger.warning("Capability check failed on overview for user=%s: %s", uid, err)
            log_security_event(ip, username, "/dashboard", f"Capability failure: {err}")
            return render_template("error.html", title="403 Forbidden", message="Access denied."), 403
        except Exception as err:
            logger.exception("Security overview load failed: %s", err)
            flash("Could not load security overview data.", "error")

        ctx = _build_overview_context(events_list, alerts_list)
        return render_template("overview.html", **ctx)

    # Viewer role: Profile + Product search
    search_term = (request.args.get("q") or "").strip()
    phone = ""
    address = ""
    products = []

    q_ok, q_reason = validate_input(search_term, "search", max_len=100, allow_empty=True)
    if not q_ok:
        log_security_event(ip, username, "/dashboard", q_reason)
        flash("Search input blocked by security filter.", "error")
        profile_cap = issue_capability(uid, role, Q_UPDATE_USER_PROFILE)
        return (
            render_template(
                "dashboard.html",
                phone=phone,
                address=address,
                products=[],
                search_term="",
                profile_cap=profile_cap,
            ),
            400,
        )

    profile_cap = issue_capability(uid, role, Q_UPDATE_USER_PROFILE)
    try:
        phone, address, products, safe = _load_profile_and_products(uid, role, username, ip, search_term)
        if not safe:
            return (
                render_template(
                    "error.html",
                    title="403 Forbidden",
                    message="Response blocked by leak detection.",
                ),
                403,
            )
    except CapabilityError as err:
        logger.warning("Capability check failed on dashboard for user=%s: %s", uid, err)
        log_security_event(ip, username, "/dashboard", f"Capability failure: {err}")
        flash("Access denied: invalid capability code.", "error")
        return render_template("error.html", title="403 Forbidden", message="Access denied."), 403
    except Exception as err:
        logger.exception("Dashboard load failed: %s", err)
        flash("Could not load dashboard data.", "error")

    return render_template(
        "dashboard.html",
        phone=phone,
        address=address,
        products=products,
        search_term=search_term,
        profile_cap=profile_cap,
    )


@user_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    uid = session["user_id"]
    username = session.get("username") or ""
    role = session["role"]
    ip = request.remote_addr or "unknown"

    if request.method == "GET":
        phone = ""
        address = ""
        profile_cap = issue_capability(uid, role, Q_UPDATE_USER_PROFILE)
        try:
            read_cap = issue_capability(uid, role, Q_GET_USER_BY_ID)
            with get_connection() as conn:
                verify_and_consume_capability(read_cap, uid, role, Q_GET_USER_BY_ID, conn=conn)
                with conn.cursor() as cur:
                    cur.execute(get_query(Q_GET_USER_BY_ID), (uid,))
                    user = cur.fetchone()
                    if user:
                        phone = decrypt_field(user["phone_nonce"], user["phone_cipher"])
                        address = decrypt_field(user["address_nonce"], user["address_cipher"])
                conn.commit()
        except CapabilityError as err:
            logger.warning("Capability check failed on profile read for user=%s: %s", uid, err)
            log_security_event(ip, username, "/profile", f"Capability failure: {err}")
            return render_template("error.html", title="403 Forbidden", message="Access denied."), 403
        except Exception as err:
            logger.exception("Profile load failed: %s", err)
            flash("Could not load profile data.", "error")

        return render_template(
            "profile.html",
            phone=phone,
            address=address,
            profile_cap=profile_cap,
        )

    # POST /profile (existing update_profile behavior)
    cap_token = request.form.get("cap_token") or ""
    phone = (request.form.get("phone") or "").strip()
    address = (request.form.get("address") or "").strip()

    p_ok, p_reason = validate_input(phone, "phone", max_len=30, allow_empty=True, format_pattern=_PHONE_PATTERN)
    if not p_ok:
        log_security_event(ip, username, "/profile", p_reason)
        return (
            render_template(
                "error.html",
                title="400 Bad Request",
                message="Profile input blocked by security filter.",
            ),
            400,
        )

    a_ok, a_reason = validate_input(address, "address", max_len=200, allow_empty=True)
    if not a_ok:
        log_security_event(ip, username, "/profile", a_reason)
        return (
            render_template(
                "error.html",
                title="400 Bad Request",
                message="Profile input blocked by security filter.",
            ),
            400,
        )

    try:
        p_nonce, p_cipher = encrypt_field(phone) if phone else (None, None)
        a_nonce, a_cipher = encrypt_field(address) if address else (None, None)

        with get_connection() as conn:
            verify_and_consume_capability(cap_token, uid, role, Q_UPDATE_USER_PROFILE, conn=conn)
            with conn.cursor() as cur:
                cur.execute(
                    get_query(Q_UPDATE_USER_PROFILE),
                    (p_nonce, p_cipher, a_nonce, a_cipher, uid),
                )
            conn.commit()
        flash("Profile updated and encrypted.", "success")
    except CapabilityError as err:
        logger.warning("Capability check failed on profile update for user=%s: %s", uid, err)
        log_security_event(ip, username, "/profile", f"Capability failure: {err}")
        return (
            render_template(
                "error.html",
                title="403 Forbidden",
                message="Invalid, expired, or reused capability code.",
            ),
            403,
        )
    except Exception as err:
        logger.exception("Profile update failed: %s", err)
        flash("Could not update profile.", "error")

    return redirect(url_for("user.dashboard"))


@user_bp.route("/products", methods=["GET"])
@login_required
def products():
    uid = session["user_id"]
    username = session.get("username") or ""
    role = session["role"]
    ip = request.remote_addr or "unknown"
    search_term = (request.args.get("q") or "").strip()

    q_ok, q_reason = validate_input(search_term, "search", max_len=100, allow_empty=True)
    if not q_ok:
        log_security_event(ip, username, "/products", q_reason)
        flash("Search input blocked by security filter.", "error")
        return render_template("products.html", products=[], search_term=""), 400

    items = []
    try:
        search_cap = issue_capability(uid, role, Q_SEARCH_PRODUCTS)
        with get_connection() as conn:
            verify_and_consume_capability(search_cap, uid, role, Q_SEARCH_PRODUCTS, conn=conn)
            like_term = f"%{search_term}%"
            with conn.cursor() as cur:
                cur.execute(get_query(Q_SEARCH_PRODUCTS), (like_term, like_term, like_term))
                items = cur.fetchall()

            safe, leak_reason = check_results_for_leaks(items, ip, username, "/products", conn=conn)
            conn.commit()
            if not safe:
                logger.warning("Leak check blocked response for user=%s: %s", username, leak_reason)
                return (
                    render_template(
                        "error.html",
                        title="403 Forbidden",
                        message="Response blocked by leak detection.",
                    ),
                    403,
                )
    except CapabilityError as err:
        logger.warning("Capability check failed on products for user=%s: %s", uid, err)
        log_security_event(ip, username, "/products", f"Capability failure: {err}")
        return render_template("error.html", title="403 Forbidden", message="Access denied."), 403
    except Exception as err:
        logger.exception("Product search failed: %s", err)
        flash("Could not search products.", "error")

    return render_template("products.html", products=items, search_term=search_term)
