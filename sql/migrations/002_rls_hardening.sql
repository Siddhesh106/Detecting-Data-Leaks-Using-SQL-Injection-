-- Migration 002: Harden PostgreSQL / Supabase Row Level Security & Least-Privilege Grants
-- Run as the database OWNER role (via scripts/setup_db.py or Supabase SQL Editor).
--
-- Architecture note:
-- This Flask application authenticates users server-side against `users.password_hash`
-- (Argon2id) and connects via the dedicated server-side `app_user` role rather than
-- exposing Supabase PostgREST to browsers. Therefore:
--   1. `PUBLIC`, `anon`, and `authenticated` PostgREST roles receive ZERO access.
--   2. `app_user` is restricted to least-privilege table grants (no DELETE/DROP/ALTER,
--      and audit/nonce tables are append-only: SELECT + INSERT, no UPDATE).
--   3. `products` RLS hides canary rows (`is_canary = FALSE`) even at the DB layer.

-- 1. Enable RLS on all tables
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE used_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_alerts ENABLE ROW LEVEL SECURITY;

-- 2. Revoke all direct table and sequence access from PUBLIC and Supabase client roles
REVOKE ALL ON TABLE users, products, used_nonces, security_events, security_alerts FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON ALL TABLES IN SCHEMA public FROM authenticated;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM authenticated;
    END IF;
END
$$;

-- 3. Tighten `app_user` role attributes and per-table privileges
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        ALTER ROLE app_user WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM app_user;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM app_user;
GRANT USAGE ON SCHEMA public TO app_user;

-- Products: read-only
GRANT SELECT ON TABLE products TO app_user;

-- Nonces, security events, and alerts: append-only (no UPDATE, no DELETE)
GRANT SELECT, INSERT ON TABLE used_nonces, security_events, security_alerts TO app_user;

-- Users: SELECT, INSERT, UPDATE only (no DELETE)
GRANT SELECT, INSERT, UPDATE ON TABLE users TO app_user;

GRANT USAGE, SELECT ON SEQUENCE users_id_seq, security_events_id_seq, security_alerts_id_seq TO app_user;

-- 4. Replace broad USING (true) policies with explicit, operation-scoped policies for `app_user`
DROP POLICY IF EXISTS app_user_select_users ON users;
DROP POLICY IF EXISTS app_user_insert_users ON users;
DROP POLICY IF EXISTS app_user_update_users ON users;
DROP POLICY IF EXISTS app_user_select_products ON products;
DROP POLICY IF EXISTS app_user_select_nonces ON used_nonces;
DROP POLICY IF EXISTS app_user_insert_nonces ON used_nonces;
DROP POLICY IF EXISTS app_user_select_events ON security_events;
DROP POLICY IF EXISTS app_user_insert_events ON security_events;
DROP POLICY IF EXISTS app_user_select_alerts ON security_alerts;
DROP POLICY IF EXISTS app_user_insert_alerts ON security_alerts;

CREATE POLICY app_user_select_users ON users
    FOR SELECT TO app_user
    USING (true);

CREATE POLICY app_user_insert_users ON users
    FOR INSERT TO app_user
    WITH CHECK (role IN ('viewer', 'analyst', 'admin') AND char_length(username) >= 3);

CREATE POLICY app_user_update_users ON users
    FOR UPDATE TO app_user
    USING (true)
    WITH CHECK (role IN ('viewer', 'analyst', 'admin') AND char_length(username) >= 3);

CREATE POLICY app_user_select_products ON products
    FOR SELECT TO app_user
    USING (is_canary = FALSE);

CREATE POLICY app_user_select_nonces ON used_nonces
    FOR SELECT TO app_user
    USING (true);

CREATE POLICY app_user_insert_nonces ON used_nonces
    FOR INSERT TO app_user
    WITH CHECK (char_length(nonce) > 0);

CREATE POLICY app_user_select_events ON security_events
    FOR SELECT TO app_user
    USING (true);

CREATE POLICY app_user_insert_events ON security_events
    FOR INSERT TO app_user
    WITH CHECK (char_length(endpoint) > 0 AND risk_level IN ('Low', 'Medium', 'High'));

CREATE POLICY app_user_select_alerts ON security_alerts
    FOR SELECT TO app_user
    USING (true);

CREATE POLICY app_user_insert_alerts ON security_alerts
    FOR INSERT TO app_user
    WITH CHECK (char_length(alert_type) > 0);
