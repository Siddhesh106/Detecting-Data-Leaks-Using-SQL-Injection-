"""PostgreSQL connection helper using psycopg 3."""

import os
from flask import current_app


def get_connection():
    """Open a new psycopg 3 connection using DATABASE_URL with a 10s connect timeout."""
    import psycopg
    from psycopg.rows import dict_row

    dsn = current_app.config.get("DATABASE_URL") or os.environ.get("DATABASE_URL", "")
    if not dsn:
        raise RuntimeError("DATABASE_URL is not configured.")
    return psycopg.connect(dsn, row_factory=dict_row, connect_timeout=10)
