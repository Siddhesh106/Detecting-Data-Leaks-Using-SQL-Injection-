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
                    sql.SQL("CREATE ROLE app_user WITH LOGIN PASSWORD {}").format(
                        sql.Literal(app_password)
                    )
                )
            else:
                cur.execute(
                    sql.SQL("ALTER ROLE app_user WITH LOGIN PASSWORD {}").format(
                        sql.Literal(app_password)
                    )
                )

            # 4. Grant minimal privileges: SELECT, INSERT, UPDATE only (no DELETE, DROP, ALTER)
            cur.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM app_user;")
            cur.execute("GRANT USAGE ON SCHEMA public TO app_user;")
            cur.execute(
                "GRANT SELECT, INSERT, UPDATE ON TABLE "
                "users, products, used_nonces, security_events, security_alerts "
                "TO app_user;"
            )
            cur.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;")

            # 5. If RLS is enabled (e.g. Supabase default), ensure app_user has policies
            cur.execute(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'app_user_select_users') THEN
                        CREATE POLICY app_user_select_users ON users FOR SELECT TO app_user USING (true);
                        CREATE POLICY app_user_insert_users ON users FOR INSERT TO app_user WITH CHECK (true);
                        CREATE POLICY app_user_update_users ON users FOR UPDATE TO app_user USING (true) WITH CHECK (true);
                        CREATE POLICY app_user_select_products ON products FOR SELECT TO app_user USING (true);
                        CREATE POLICY app_user_select_nonces ON used_nonces FOR SELECT TO app_user USING (true);
                        CREATE POLICY app_user_insert_nonces ON used_nonces FOR INSERT TO app_user WITH CHECK (true);
                        CREATE POLICY app_user_select_events ON security_events FOR SELECT TO app_user USING (true);
                        CREATE POLICY app_user_insert_events ON security_events FOR INSERT TO app_user WITH CHECK (true);
                        CREATE POLICY app_user_select_alerts ON security_alerts FOR SELECT TO app_user USING (true);
                        CREATE POLICY app_user_insert_alerts ON security_alerts FOR INSERT TO app_user WITH CHECK (true);
                    END IF;
                END
                $$;
                """
            )

    print("Database setup complete. Low-privilege role 'app_user' configured.")


if __name__ == "__main__":
    main()
