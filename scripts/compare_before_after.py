"""LOCAL-ONLY Before vs. After SQL Injection Comparison.

Uses an in-memory SQLite database with fake data for the deliberately vulnerable
'Before' version. Never deployed and never imported by the production Flask app.
"""

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.security.detector import detect_sqli


def _setup_fake_vulnerable_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE fake_products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, is_canary INTEGER)"
    )
    conn.executemany(
        "INSERT INTO fake_products (name, category, is_canary) VALUES (?, ?, ?)",
        [
            ("USB-C Hub", "Accessories", 0),
            ("Mechanical Keyboard", "Peripherals", 0),
            ("FAKE-CANARY-SECRET", "Internal", 1),
        ],
    )
    return conn


def run_vulnerable_search(query: str) -> list[tuple]:
    """Deliberately vulnerable string-joined SQL (LOCAL DEMO ONLY)."""
    conn = _setup_fake_vulnerable_db()
    # Deliberate vulnerability: unvalidated string interpolation
    sql = f"SELECT id, name, category, is_canary FROM fake_products WHERE is_canary = 0 AND name LIKE '%{query}%'"
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def run_protected_check(query: str) -> tuple[bool, str]:
    """Protected Layer 1 check (paired with Layer 2 capability codes & parameterized SQL)."""
    reason = detect_sqli(query)
    if reason:
        return False, reason
    return True, "Allowed (passed to parameterized query)"


if __name__ == "__main__":
    attacks = [
        "' OR 1=1 --",
        "x' OR '1'='1",
        "USB' UNION SELECT id, name, category, is_canary FROM fake_products --",
    ]
    print("| Attack Input | Before (Vulnerable) | After (Protected) |")
    print("|---|---|---|")
    for atk in attacks:
        leaked_rows = run_vulnerable_search(atk)
        canary_leaked = any(r[3] == 1 for r in leaked_rows)
        allowed, msg = run_protected_check(atk)
        before_str = f"LEAKED {len(leaked_rows)} rows (canary={canary_leaked})"
        after_str = f"BLOCKED ({msg})" if not allowed else f"ALLOWED ({msg})"
        print(f"| `{atk}` | {before_str} | {after_str} |")
