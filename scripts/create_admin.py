"""CLI-only script to create an admin user.

Admins can never be created through the web registration form.
Usage:
    .venv/Scripts/python.exe scripts/create_admin.py --username admin1
"""

import argparse
import getpass
import os
import sys
from pathlib import Path
from dotenv import load_dotenv
import psycopg

# Ensure project root is on sys.path when invoked as a script
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.queries import Q_CREATE_USER, get_query
from app.security.crypto import hash_password

load_dotenv()


def _prompt_masked_password(prompt: str) -> str:
    """Prompt for a password, echoing '*' on Windows terminals so typing is visible."""
    if sys.platform == "win32" and sys.stdin.isatty():
        import msvcrt

        sys.stdout.write(prompt)
        sys.stdout.flush()
        chars: list[str] = []
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                break
            if ch == "\x03":  # Ctrl+C
                raise KeyboardInterrupt
            if ch in ("\b", "\x7f"):  # Backspace
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
            else:
                chars.append(ch)
                sys.stdout.write("*")
                sys.stdout.flush()
        return "".join(chars)

    return getpass.getpass(prompt)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create an admin user.")
    parser.add_argument("--username", required=True, help="Admin username (3-50 chars)")
    parser.add_argument("--password", required=False, help="Optional admin password (min 8 chars)")
    args = parser.parse_args()

    username = args.username.strip()
    if not (3 <= len(username) <= 50) or not username.replace("_", "").isalnum():
        raise SystemExit("ERROR: Username must be 3-50 alphanumeric/underscore chars.")

    password = args.password or _prompt_masked_password("Admin password (min 8 chars): ")
    if len(password) < 8:
        raise SystemExit("ERROR: Password must be at least 8 characters.")

    dsn = os.environ.get("DATABASE_URL", "")
    if not dsn:
        raise SystemExit("ERROR: DATABASE_URL is not set in .env")

    pw_hash = hash_password(password)
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(get_query(Q_CREATE_USER), (username, pw_hash, "admin"))
            row = cur.fetchone()
        conn.commit()

    print(f"Created admin user '{row[1]}' (id={row[0]}).")


if __name__ == "__main__":
    main()
