-- Schema for "Detecting Data Leaks Using SQL Injection"
-- Run this file using the database OWNER role (via scripts/setup_db.py).

-- 1. Users table: Argon2id password hash + AES-256-GCM encrypted phone/address
CREATE TABLE IF NOT EXISTS users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(50) UNIQUE NOT NULL CHECK (char_length(username) >= 3),
    password_hash   TEXT NOT NULL,
    role            VARCHAR(20) NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer', 'analyst', 'admin')),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    phone_nonce     BYTEA,
    phone_cipher    BYTEA,
    address_nonce   BYTEA,
    address_cipher  BYTEA,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Products table: searchable catalog + hidden canary record for leak detection
CREATE TABLE IF NOT EXISTS products (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    category    VARCHAR(50) NOT NULL,
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    description TEXT NOT NULL,
    is_canary   BOOLEAN NOT NULL DEFAULT FALSE
);

-- 3. Used nonces table: prevents replay of Layer 2 capability codes
CREATE TABLE IF NOT EXISTS used_nonces (
    nonce       VARCHAR(64) PRIMARY KEY,
    used_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Security events: logs every blocked request & RBAC audit event (never passwords or keys)
CREATE TABLE IF NOT EXISTS security_events (
    id          SERIAL PRIMARY KEY,
    event_time  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address  VARCHAR(45) NOT NULL,
    username    VARCHAR(50),
    endpoint    VARCHAR(100) NOT NULL,
    event_type  VARCHAR(50) NOT NULL DEFAULT 'other',
    risk_level  VARCHAR(10) NOT NULL DEFAULT 'Low',
    risk_reason TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_ip_time
    ON security_events (ip_address, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_type_time
    ON security_events (event_type, event_time DESC);

-- 5. Security alerts: raised on 5 blocks/10min per IP, >50 rows, or canary leak
CREATE TABLE IF NOT EXISTS security_alerts (
    id          SERIAL PRIMARY KEY,
    alert_time  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    alert_type  VARCHAR(50) NOT NULL,
    ip_address  VARCHAR(45),
    username    VARCHAR(50),
    details     TEXT NOT NULL
);

-- Enable Row Level Security on every table (default-deny for anon/authenticated)
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE used_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_alerts ENABLE ROW LEVEL SECURITY;

-- Revoke default public privileges
REVOKE ALL ON TABLE users, products, used_nonces, security_events, security_alerts FROM PUBLIC;
