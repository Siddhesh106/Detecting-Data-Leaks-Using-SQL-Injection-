"""Database setup script (run with the OWNER_DATABASE_URL).

Creates tables, seeds sample products + canary record, and configures
the low-privilege `app_user` role with NO DELETE, DROP, or ALTER rights.
"""

import os
from pathlib import Path
from dotenv import load_dotenv
import psycopg
from psycopg import sql

load_dotenv()

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    owner_dsn = os.environ.get("OWNER_DATABASE_URL", "")
    app_password = os.environ.get("APP_DB_PASSWORD", "")
    if not owner_dsn:
        raise SystemExit("ERROR: OWNER_DATABASE_URL is not set in .env")
    if not app_password:
        raise SystemExit("ERROR: APP_DB_PASSWORD is not set in .env")

    schema_sql = (ROOT / "sql" / "schema.sql").read_text(encoding="utf-8")
    seed_sql = (ROOT / "sql" / "seed.sql").read_text(encoding="utf-8")
    rls_sql = (ROOT / "sql" / "migrations" / "002_rls_hardening.sql").read_text(encoding="utf-8")

    with psycopg.connect(owner_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            # 1. Create tables & indexes
            cur.execute(schema_sql)

            # 2. Seed sample products & canary record
            cur.execute(seed_sql)

            # 3. Create or update low-privilege role `app_user`
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'app_user';")
            if cur.fetchone() is None:
                cur.execute(
                    sql.SQL("CREATE ROLE app_user WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS").format(
                        sql.Literal(app_password)
                    )
                )
            else:
                cur.execute(
                    sql.SQL("ALTER ROLE app_user WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS").format(
                        sql.Literal(app_password)
                    )
                )

            # 4. Apply RLS hardening, revoke anon/authenticated/PUBLIC access, and set minimal grants
            cur.execute(rls_sql)

    print("Database setup complete. Low-privilege role 'app_user' and RLS configured.")


if __name__ == "__main__":
    main()
