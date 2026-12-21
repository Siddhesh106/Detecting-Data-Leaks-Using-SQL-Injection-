"""Authentication routes and server-side RBAC decorators."""

import functools
import logging
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from app import limiter
from app.db import get_connection
from app.queries import (
    Q_CREATE_USER,
    Q_GET_USER_AUTH_STATE,
    Q_GET_USER_BY_USERNAME,
    get_query,
)
from app.security.crypto import hash_password, verify_password
from app.security.detector import log_security_event, validate_input

auth_bp = Blueprint("auth", __name__)
logger = logging.getLogger(__name__)
# Pre-computed Argon2id dummy hash so unknown-username logins perform constant-time verification.
_DUMMY_HASH = hash_password("timing-equalizer-placeholder-not-used")


def _refresh_session_user() -> dict | None:
    """Fetch fresh role and active status from DB so changes apply on the next request."""
    uid = session.get("user_id")
    if not uid:
        return None
    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(get_query(Q_GET_USER_AUTH_STATE), (uid,))
                user = cur.fetchone()
    except Exception as err:
        logger.exception("Failed to refresh user auth state: %s", err)
        return None

    if not user or not user.get("is_active", True):
        return None

    session["role"] = user["role"]
    session["username"] = user["username"]
    return user


def roles_required(*allowed_roles: str):
    """Require an authenticated, active user whose DB role is in allowed_roles."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "error")
                return redirect(url_for("auth.login"))

            user = _refresh_session_user()
            if user is None:
                session.clear()
                flash("Your session is invalid or your account has been disabled.", "error")
                return redirect(url_for("auth.login"))

            if allowed_roles and user["role"] not in allowed_roles:
                return (
                    render_template(
                        "error.html",
                        title="403 Forbidden",
                        message="You do not have permission to access this resource.",
                    ),
                    403,
                )
            return view(*args, **kwargs)
        return wrapped
    return decorator


def login_required(view):
    """Allow any active authenticated role (viewer, analyst, admin)."""
    return roles_required("viewer", "analyst", "admin")(view)


@auth_bp.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("user.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    # Layer 1 validation on username (never run SQLi pattern detection on passwords)
    ok, reason = validate_input(username, "username", max_len=50, allow_empty=False)
    if not ok:
        log_security_event(request.remote_addr or "unknown", username[:50], "/register", reason)
        flash("Invalid username input.", "error")
        return render_template("register.html"), 400
    if len(username) < 3 or not username.replace("_", "").isalnum():
        flash("Username must be 3-50 alphanumeric or underscore characters.", "error")
        return render_template("register.html"), 400
    if len(password) < 8 or len(password) > 128:
        flash("Password must be between 8 and 128 characters.", "error")
        return render_template("register.html"), 400

    pw_hash = hash_password(password)

    # Nobody can choose their own role at registration; always 'viewer'.
    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(get_query(Q_CREATE_USER), (username, pw_hash, "viewer"))
                user = cur.fetchone()
            conn.commit()
    except Exception as err:
        if getattr(err, "sqlstate", None) == "23505" or type(err).__name__ == "UniqueViolation":
            flash("Username is already taken.", "error")
            return render_template("register.html"), 409
        logger.exception("Registration failed: %s", err)
        flash("Could not complete registration. Please try again.", "error")
        return render_template("register.html"), 500

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    flash("Account created successfully.", "success")
    return redirect(url_for("user.dashboard"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not username or not password or len(password) > 128:
        flash("Username or password is incorrect", "error")
        return render_template("login.html"), 400

    # Layer 1 check on username only (never run SQLi pattern detection on passwords)
    ok, reason = validate_input(username, "username", max_len=50, allow_empty=False)
    if not ok:
        log_security_event(request.remote_addr or "unknown", username[:50], "/login", reason)
        flash("Username or password is incorrect", "error")
        return render_template("login.html"), 400

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(get_query(Q_GET_USER_BY_USERNAME), (username,))
                user = cur.fetchone()
    except Exception as err:
        logger.exception("Login lookup failed: %s", err)
        flash("Login failed. Please try again.", "error")
        return render_template("login.html"), 500

    pw_hash = user["password_hash"] if user else _DUMMY_HASH
    password_ok = verify_password(pw_hash, password)
    if not user or not password_ok:
        log_security_event(
            request.remote_addr or "unknown",
            username[:50],
            "/login",
            "Failed sign-in attempt.",
            event_type="failed_login",
        )
        flash("Username or password is incorrect", "error")
        return render_template("login.html"), 401

    if not user.get("is_active", True):
        flash("This account has been disabled.", "error")
        return render_template("login.html"), 403

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    flash("Logged in.", "success")
    return redirect(url_for("user.dashboard"))


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))
