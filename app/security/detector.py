"""Layer 1 protection (input validation & SQLi detection) and leak-detection alerting."""

import logging
import re
from app.db import get_connection
from app.queries import (
    Q_COUNT_RECENT_IP_BLOCKS,
    Q_CREATE_ALERT,
    Q_LOG_SECURITY_EVENT,
    get_query,
)

logger = logging.getLogger(__name__)

# Compiled SQLi detection patterns (never applied to passwords).
_SQLI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "tautology",
        re.compile(
            r"('\s*or\s+\d+\s*=\s*\d+|'\s*or\s+'[^']+'\s*=\s*'[^']+'|\bor\s+1\s*=\s*1\b|\bor\s+true\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "union_select",
        re.compile(r"\bunion\b(?:\s+all)?\s+\bselect\b", re.IGNORECASE),
    ),
    (
        "stacked_query",
        re.compile(
            r";\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec|execute)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "comment_sequence",
        re.compile(r"(--\s|--$|/\*|\*/)"),
    ),
    (
        "time_delay",
        re.compile(r"(\b(?:pg_sleep|sleep|benchmark)\s*\(|\bwaitfor\s+delay\b)", re.IGNORECASE),
    ),
]


def detect_sqli(text: str) -> str | None:
    """Return a short reason string if text looks like SQL injection, else None.

    Ordinary apostrophes such as "O'Brien" are allowed.
    """
    for label, pattern in _SQLI_PATTERNS:
        if pattern.search(text):
            return f"SQLi pattern detected ({label})"
    return None


def validate_input(
    value: object,
    field_name: str,
    max_len: int,
    allow_empty: bool = True,
    format_pattern: re.Pattern[str] | None = None,
) -> tuple[bool, str | None]:
    """Layer 1 check: validate type, length, optional format, and SQLi patterns."""
    if not isinstance(value, str):
        return False, f"Invalid type for {field_name}"

    cleaned = value.strip()
    if not allow_empty and not cleaned:
        return False, f"{field_name} is required"
    if len(cleaned) > max_len:
        return False, f"{field_name} exceeds max length ({max_len})"
    if cleaned and format_pattern is not None and not format_pattern.fullmatch(cleaned):
        return False, f"Invalid format for {field_name}"

    sqli_reason = detect_sqli(cleaned)
    if sqli_reason:
        return False, f"{field_name}: {sqli_reason}"

    return True, None


def _infer_event_type(reason: str) -> str:
    """Map a human-readable block reason to a structured event_type for reporting."""
    lower = reason.lower()
    for label, _ in _SQLI_PATTERNS:
        if f"({label})" in lower:
            return label
    if "capability" in lower:
        return "capability_failure"
    if "invalid" in lower or "exceeds" in lower or "required" in lower:
        return "validation_error"
    return "other"


_RISK_RULES: dict[str, tuple[str, str]] = {
    "union_select": ("High", "Direct data extraction attempt (UNION SELECT)."),
    "stacked_query": ("High", "Multi-statement SQL execution attempt."),
    "time_delay": ("High", "Blind SQLi time-delay or DoS probe."),
    "tautology": ("Medium", "Authentication or filter bypass attempt (tautology)."),
    "comment_sequence": ("Medium", "SQL comment truncation attempt."),
    "capability_failure": ("Medium", "Missing, altered, expired, or replayed capability code."),
    "failed_login": ("Medium", "Failed authentication attempt."),
    "validation_error": ("Low", "Input failed length, type, or format validation."),
    "role_change": ("Low", "Admin updated an account role."),
    "account_disabled": ("Low", "Admin disabled an account."),
    "account_enabled": ("Low", "Admin re-enabled an account."),
    "account_created": ("Low", "Admin created a new account."),
}


def compute_risk_score(event_type: str, reason: str = "") -> tuple[str, str]:
    """Return (risk_level, short_reason) for a security event."""
    if event_type in _RISK_RULES:
        return _RISK_RULES[event_type]
    lower = reason.lower()
    if "canary" in lower or "excessive" in lower:
        return "High", "Potential data leak detected in query results."
    return "Low", "Routine security or audit event."


def log_security_event(
    ip_address: str,
    username: str | None,
    endpoint: str,
    reason: str,
    event_type: str | None = None,
    conn=None,
) -> None:
    """Log a blocked request or audit event to security_events and alert if IP >= 5 blocks in 10 min."""
    resolved_type = event_type or _infer_event_type(reason)
    risk_level, risk_reason = compute_risk_score(resolved_type, reason)
    owns_conn = conn is None
    db_conn = get_connection() if owns_conn else conn
    try:
        with db_conn.cursor() as cur:
            cur.execute(
                get_query(Q_LOG_SECURITY_EVENT),
                (ip_address, username, endpoint, resolved_type, risk_level, risk_reason, reason),
            )
            if resolved_type not in ("role_change", "account_disabled", "account_enabled", "account_created"):
                cur.execute(get_query(Q_COUNT_RECENT_IP_BLOCKS), (ip_address,))
                row = cur.fetchone()
                block_count = row["block_count"] if row else 0
                if block_count >= 5:
                    cur.execute(
                        get_query(Q_CREATE_ALERT),
                        (
                            "HIGH_BLOCK_RATE",
                            ip_address,
                            username,
                            f"{block_count} blocked requests from {ip_address} in the last 10 minutes.",
                        ),
                    )
        if owns_conn:
            db_conn.commit()
    except Exception as err:
        logger.exception("Failed to log security event: %s", err)
    finally:
        if owns_conn:
            db_conn.close()


def check_results_for_leaks(
    rows: list[dict],
    ip_address: str,
    username: str | None,
    endpoint: str,
    conn=None,
) -> tuple[bool, str | None]:
    """Check query results for >50 rows or any fake canary record; raise alerts if found."""
    alert_type = None
    details = None

    if len(rows) > 50:
        alert_type = "EXCESSIVE_ROWS"
        details = f"Query at {endpoint} returned {len(rows)} rows (> 50 limit)."
    elif any(bool(r.get("is_canary")) for r in rows):
        alert_type = "CANARY_RECORD_LEAK"
        details = f"Canary record appeared in query result at {endpoint}."

    if alert_type is None:
        return True, None

    owns_conn = conn is None
    db_conn = get_connection() if owns_conn else conn
    try:
        with db_conn.cursor() as cur:
            cur.execute(
                get_query(Q_CREATE_ALERT),
                (alert_type, ip_address, username, details),
            )
        if owns_conn:
            db_conn.commit()
    except Exception as err:
        logger.exception("Failed to create leak alert: %s", err)
    finally:
        if owns_conn:
            db_conn.close()

    return False, details
