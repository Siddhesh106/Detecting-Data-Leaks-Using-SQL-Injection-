"""Single file holding all parameterized SQL queries, each with a fixed query ID."""

# Fixed Query IDs
Q_CREATE_USER = "Q_CREATE_USER"
Q_GET_USER_BY_USERNAME = "Q_GET_USER_BY_USERNAME"
Q_GET_USER_BY_ID = "Q_GET_USER_BY_ID"
Q_GET_USER_AUTH_STATE = "Q_GET_USER_AUTH_STATE"
Q_LIST_USERS = "Q_LIST_USERS"
Q_UPDATE_USER_ROLE = "Q_UPDATE_USER_ROLE"
Q_SET_USER_ACTIVE = "Q_SET_USER_ACTIVE"
Q_UPDATE_USER_PROFILE = "Q_UPDATE_USER_PROFILE"
Q_SEARCH_PRODUCTS = "Q_SEARCH_PRODUCTS"
Q_CONSUME_NONCE = "Q_CONSUME_NONCE"
Q_LOG_SECURITY_EVENT = "Q_LOG_SECURITY_EVENT"
Q_COUNT_RECENT_IP_BLOCKS = "Q_COUNT_RECENT_IP_BLOCKS"
Q_CREATE_ALERT = "Q_CREATE_ALERT"
Q_GET_SECURITY_EVENTS = "Q_GET_SECURITY_EVENTS"
Q_FILTER_SECURITY_EVENTS = "Q_FILTER_SECURITY_EVENTS"
Q_EVENT_COUNTS_BY_TYPE = "Q_EVENT_COUNTS_BY_TYPE"
Q_GET_SECURITY_ALERTS = "Q_GET_SECURITY_ALERTS"

# Every SQL statement uses %s placeholders. Never build SQL by joining strings.
QUERIES: dict[str, str] = {
    Q_CREATE_USER: """
        INSERT INTO users (username, password_hash, role)
        VALUES (%s, %s, %s)
        RETURNING id, username, role, is_active;
    """,
    Q_GET_USER_BY_USERNAME: """
        SELECT id, username, password_hash, role, is_active,
               phone_nonce, phone_cipher, address_nonce, address_cipher
        FROM users
        WHERE username = %s;
    """,
    Q_GET_USER_BY_ID: """
        SELECT id, username, role, is_active,
               phone_nonce, phone_cipher, address_nonce, address_cipher
        FROM users
        WHERE id = %s;
    """,
    Q_GET_USER_AUTH_STATE: """
        SELECT id, username, role, is_active
        FROM users
        WHERE id = %s;
    """,
    Q_LIST_USERS: """
        SELECT id, username, role, is_active, created_at
        FROM users
        ORDER BY id ASC;
    """,
    Q_UPDATE_USER_ROLE: """
        UPDATE users
        SET role = %s
        WHERE id = %s
        RETURNING id, username, role, is_active;
    """,
    Q_SET_USER_ACTIVE: """
        UPDATE users
        SET is_active = %s
        WHERE id = %s
        RETURNING id, username, role, is_active;
    """,
    Q_UPDATE_USER_PROFILE: """
        UPDATE users
        SET phone_nonce = %s,
            phone_cipher = %s,
            address_nonce = %s,
            address_cipher = %s
        WHERE id = %s;
    """,
    Q_SEARCH_PRODUCTS: """
        SELECT id, name, category, price_cents, description, is_canary
        FROM products
        WHERE is_canary = FALSE
          AND (name ILIKE %s OR category ILIKE %s OR description ILIKE %s)
        ORDER BY id ASC
        LIMIT 51;
    """,
    Q_CONSUME_NONCE: """
        INSERT INTO used_nonces (nonce)
        VALUES (%s)
        ON CONFLICT (nonce) DO NOTHING
        RETURNING nonce;
    """,
    Q_LOG_SECURITY_EVENT: """
        INSERT INTO security_events (ip_address, username, endpoint, event_type, risk_level, risk_reason, reason)
        VALUES (%s, %s, %s, %s, %s, %s, %s);
    """,
    Q_COUNT_RECENT_IP_BLOCKS: """
        SELECT COUNT(*) AS block_count
        FROM security_events
        WHERE ip_address = %s
          AND event_time >= NOW() - INTERVAL '10 minutes';
    """,
    Q_CREATE_ALERT: """
        INSERT INTO security_alerts (alert_type, ip_address, username, details)
        VALUES (%s, %s, %s, %s);
    """,
    Q_GET_SECURITY_EVENTS: """
        SELECT id, event_time, ip_address, username, endpoint, event_type, risk_level, risk_reason, reason
        FROM security_events
        ORDER BY event_time DESC
        LIMIT 100;
    """,
    Q_FILTER_SECURITY_EVENTS: """
        SELECT id, event_time, ip_address, username, endpoint, event_type, risk_level, risk_reason, reason
        FROM security_events
        WHERE (%s::date IS NULL OR event_time::date >= %s::date)
          AND (%s::date IS NULL OR event_time::date <= %s::date)
          AND (%s::text IS NULL OR event_type = %s::text)
        ORDER BY event_time DESC
        LIMIT 500;
    """,
    Q_EVENT_COUNTS_BY_TYPE: """
        SELECT event_type, COUNT(*) AS total
        FROM security_events
        WHERE (%s::date IS NULL OR event_time::date >= %s::date)
          AND (%s::date IS NULL OR event_time::date <= %s::date)
          AND (%s::text IS NULL OR event_type = %s::text)
        GROUP BY event_type
        ORDER BY total DESC, event_type ASC;
    """,
    Q_GET_SECURITY_ALERTS: """
        SELECT id, alert_time, alert_type, ip_address, username, details
        FROM security_alerts
        ORDER BY alert_time DESC
        LIMIT 100;
    """,
}


def get_query(query_id: str) -> str:
    """Return the SQL string for a registered query ID."""
    if query_id not in QUERIES:
        raise KeyError(f"Unknown query ID: {query_id}")
    return QUERIES[query_id]
