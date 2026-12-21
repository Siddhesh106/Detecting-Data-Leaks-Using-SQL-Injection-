# Detecting Data Leaks Using SQL Injection (LeakGuard)

A production-ready **Flask + PostgreSQL** web application and security operations console that **prevents**, **detects**, and **logs** SQL injection attacks and unauthorized data leaks in real time.

Instead of relying on a single defense, every request travels through a **defense-in-depth pipeline**: input validation & SQLi pattern detection, parameterized SQL execution, short-lived HMAC-SHA256 capability tokens with one-time nonces, post-query leak/canary checks, and authenticated field-level encryption.

---

## Table of Contents

- [How the Project Works](#how-the-project-works)
- [Website Interface Showcase](#website-interface-showcase)
- [Role-Based Access Control (RBAC)](#role-based-access-control-rbac)
- [Project Structure](#project-structure)
- [Local Setup Guide](#local-setup-guide)
- [Verification & Benchmarks](#verification--benchmarks)
- [Production Deployment](#production-deployment)
- [Contributing](#contributing)

---

## How the Project Works

```text
HTTP Request
   │
   ├─► 1. Auth, RBAC & Rate Limiting (Flask-Limiter + DB-backed role check)
   │
   ├─► 2. Layer 1: Input Validation & SQLi Detection (app/security/detector.py)
   │        • Checks type, max length, and format (e.g., phone regex)
   │        • Detects tautologies, UNION SELECT, stacked queries, SQL comments, time delays
   │        • Allows normal apostrophes like "O'Brien" (0% false positives in benchmark)
   │        • Blocked inputs ─► HTTP 400 + logged to security_events with risk score
   │
   ├─► 3. Layer 2: Capability Code Verification (app/security/capability.py)
   │        • HMAC-SHA256 signed token bound to user_id, role, query_id, 2-min expiry, nonce
   │        • One-time nonce inserted into PostgreSQL (used_nonces) to block replay attacks
   │        • Tampered / expired / reused tokens ─► HTTP 403 + logged to security_events
   │
   ├─► 4. Parameterized SQL Only (app/queries.py) + Least-Privilege Role (app_user)
   │        • Fixed query IDs (Q_*) with %s placeholders — zero SQL string concatenation
   │        • app_user only has SELECT, INSERT, UPDATE (no DELETE, DROP, or ALTER)
   │
   └─► 5. Post-Query Leak Detection & Alerting (app/security/detector.py)
            • Blocks responses returning > 50 rows (EXCESSIVE_ROWS)
            • Blocks responses containing a hidden canary record (CANARY_RECORD_LEAK)
            • Raises HIGH_BLOCK_RATE alert if an IP hits ≥ 5 blocks in 10 minutes
```

### Core Security Controls

| Control | Implementation | Purpose |
|---|---|---|
| **Layer 1 Detection** | `app/security/detector.py` | Blocks `tautology`, `union_select`, `stacked_query`, `comment_sequence`, and `time_delay` payloads with risk levels (`Low`, `Medium`, `High`). Passwords are never scanned by SQLi regexes. |
| **Layer 2 Capability Codes** | `app/security/capability.py` | Every protected DB query requires a fresh HMAC-SHA256 token signed with `CAPABILITY_HMAC_KEY_HEX` (separate from `AES_KEY_HEX`). |
| **Password Hashing** | `app/security/crypto.py` | Passwords hashed using **Argon2id** (`argon2-cffi`). |
| **Field Encryption** | `app/security/crypto.py` | User `phone` and `address` encrypted with **AES-256-GCM** using a fresh random 12-byte nonce on every save. |
| **Canary Record Trap** | `sql/seed.sql` | Hidden `is_canary = TRUE` row in `products` detects and blocks unauthorized broad data dumps. |
| **CSV Formula Safety** | `app/routes/admin.py` | Report exports prefix cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'` so Excel cannot execute formulas. |
| **Transport & Headers** | `app/__init__.py`, `app/config.py` | CSRF protection, `ProxyFix`, `HttpOnly` / `SameSite=Lax` / `Secure` session cookies, `CSP`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`. |

---

## Website Interface Showcase

The UI uses server-rendered Flask Jinja2 templates, a custom CSS design system (`app/static/style.css`), and Chart.js for interactive visualizations.

### 1. Sign In (`/login`)
Split-screen authentication console with generic failure messages (*"Username or password is incorrect"*) to prevent username enumeration, CSRF protection, and login rate limiting.

![Sign in screen](docs/screenshots/01-login.png)

### 2. Security Overview (`/dashboard` — Analyst & Admin)
Real-time 24-hour operational view displaying **Requests inspected**, **Blocked attempts**, **High-risk events**, **Open alerts**, an hourly bar chart highlighting the peak attack hour in red, **Most targeted pages**, and **Recent alerts**.

![Security overview screen](docs/screenshots/02-security-overview.png)

### 3. Detection Logs (`/logs` & `/admin/events` — Analyst & Admin)
Filterable, paginated audit log (Date range, Attack type, Risk level, IP/page search) with keyboard-accessible row selection to inspect the captured input in plain text, which protection layer caught it, the triggered rule, and the risk explanation.

![Detection logs screen](docs/screenshots/03-detection-logs.png)

### 4. Reports & Excel-Safe CSV Export (`/reports` & `/admin/reports` — Analyst & Admin)
Date- and risk-filtered summary cards, **Detections per day** trend chart, **By attack type** breakdown, matching events table, and one-click **Download CSV** sanitized against spreadsheet formula injection.

![Reports screen](docs/screenshots/04-reports.png)

### 5. Capability Code Demo (`/demo` & `/admin/demo` — Admin only)
Interactive playground to inspect Layer 2 enforcement: issues a live HMAC-SHA256 token (with a 2:00 countdown timer, bound user, query ID, and nonce status) and lets you test **Submit unchanged**, **Alter one character**, **Reuse used code**, and **Submit after expiry**.

![Capability code demo screen](docs/screenshots/05-capability-demo.png)

### 6. User Management (`/users` & `/admin/users` — Admin only)
Admins can create new accounts (passwords hashed with Argon2id), change user roles (`Viewer`, `Analyst`, `Admin`), and enable or disable accounts. Role changes and account disables take effect on the user's very next HTTP request.

![Users management screen](docs/screenshots/06-users.png)

### 7. Encrypted Profile (`/profile` & `/dashboard` for Viewer)
View and update contact details (`phone` and `address`), encrypted client-side on the server using **AES-256-GCM** with a new random 12-byte nonce on every save.

![Profile screen](docs/screenshots/07-profile.png)

### 8. Product Search (`/products` & `/dashboard` for Viewer)
Catalog search backed by parameterized queries (`Q_SEARCH_PRODUCTS`), protected by Layer 1 SQLi detection, Layer 2 capability verification, and post-query canary/row-limit leak checks.

![Product search screen](docs/screenshots/08-product-search.png)

---

## Role-Based Access Control (RBAC)

Sidebar links and server-side route decorators (`@roles_required`) strictly enforce least-privilege access:

| Screen / Route | Viewer | Analyst | Admin |
|---|:---:|:---:|:---:|
| `/login`, `/register` | Public | Public | Public |
| `/profile`, `/products` | Allowed | Allowed | Allowed |
| `/dashboard` | Profile & Search | Security Overview | Security Overview |
| `/logs`, `/admin/events` | `403` | Allowed | Allowed |
| `/reports`, `/reports/csv` | `403` | Allowed | Allowed |
| `/demo`, `/admin/demo` | `403` | `403` | Allowed |
| `/users`, `/admin/users` | `403` | `403` | Allowed |

---

## Project Structure

```text
app/
  __init__.py          # App factory, ProxyFix, CSP & security headers, error handlers
  config.py            # Environment config, cookie flags & key validation
  db.py                # PostgreSQL connection helper (psycopg)
  queries.py           # Fixed-ID parameterized SQL registry (Q_*)
  routes/
    auth.py            # Sign in, register, sign out, DB-refreshed RBAC decorators
    user.py            # Profile, product search, security overview
    admin.py           # Detection logs, reports + CSV, user management, capability demo
  security/
    capability.py      # Layer 2 HMAC-SHA256 capability codes & PostgreSQL nonce store
    crypto.py          # Argon2id password hashing & AES-256-GCM field encryption
    detector.py        # Layer 1 SQLi detection, risk scoring, leak checks & alerting
  static/
    style.css          # CSS variables design system & responsive sidebar layout
  templates/           # Jinja2 server-rendered HTML templates
docs/
  screenshots/         # UI screenshots embedded in this README
scripts/
  setup_db.py          # Creates schema, seeds data & configures low-privilege app_user
  create_admin.py      # CLI-only script to create Admin accounts
  run_eval.py          # 100-input benchmark (50 SQLi payloads + 50 normal inputs)
  compare_before_after.py  # Local SQLite vulnerable vs. protected query comparison
sql/
  schema.sql           # PostgreSQL schema (users, products, used_nonces, events, alerts)
  seed.sql             # Sample product catalog + hidden canary record
tests/                 # Pytest unit and integration test suite (38 tests)
Procfile               # Gunicorn web process definition
render.yaml            # Render blueprint deployment configuration
requirements.txt       # Python dependencies
wsgi.py                # WSGI entry point
```

---

## Local Setup Guide

Follow these steps to run the project locally with PostgreSQL (local Postgres or Supabase).

### Prerequisites
- **Python 3.12+** (tested on Python 3.12–3.14)
- **PostgreSQL 14+** (local PostgreSQL instance or a free [Supabase](https://supabase.com/) PostgreSQL database)
- **Git**

### 1. Clone the repository
```bash
git clone https://github.com/Siddhesh106/Detecting-Data-Leaks-Using-SQL-Injection-.git
cd Detecting-Data-Leaks-Using-SQL-Injection-
```

### 2. Create a virtual environment and install dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Configure environment variables

Copy `.env.example` to `.env`:
```powershell
# Windows
copy .env.example .env

# macOS / Linux
cp .env.example .env
```

Generate **three separate** 64-hex-character (32-byte) secret keys (run this command three times):
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Update `.env` with your keys and database connection strings:
```env
FLASK_SECRET_KEY=<64-hex-chars-key-1>
AES_KEY_HEX=<64-hex-chars-key-2>
CAPABILITY_HMAC_KEY_HEX=<64-hex-chars-key-3>

# Least-privilege role used by the Flask app (created by scripts/setup_db.py)
DATABASE_URL=postgresql://app_user:<your_app_db_password>@<host>:5432/postgres?sslmode=require

# Owner/admin connection used ONLY once by scripts/setup_db.py
OWNER_DATABASE_URL=postgresql://postgres:<owner_password>@<host>:5432/postgres?sslmode=require
APP_DB_PASSWORD=<your_app_db_password>

# Set to false on http://127.0.0.1 local dev; set to true behind HTTPS in production
SESSION_COOKIE_SECURE=false
```

> **Note:** `CAPABILITY_HMAC_KEY_HEX` must be different from `AES_KEY_HEX` (the app enforces key separation at startup). Also keep `SESSION_COOKIE_SECURE=false` when testing locally over `http://127.0.0.1`, otherwise browsers will not send the session cookie over plain HTTP.

### 4. Initialize the database & create an Admin user

Run the setup script (creates tables, indexes, sample products + canary record, and the restricted `app_user` role):
```bash
# Windows
.venv\Scripts\python.exe scripts/setup_db.py

# macOS / Linux
python scripts/setup_db.py
```

Create your first administrator account (admins can only be created via CLI, never via `/register`):
```bash
# Windows
.venv\Scripts\python.exe scripts/create_admin.py --username admin1 --password "StrongPassword123!"

# macOS / Linux
python scripts/create_admin.py --username admin1 --password "StrongPassword123!"
```

### 5. Start the development server
```bash
# Windows
.venv\Scripts\python.exe -m flask --app wsgi:app run --port 5000

# macOS / Linux
flask --app wsgi:app run --port 5000
```

Open **http://127.0.0.1:5000/login** in your browser and sign in with the admin account you created.

---

## Verification & Benchmarks

### Run the automated test suite
Tests run against isolated in-memory doubles (no live database required):
```bash
.venv\Scripts\python.exe -m pytest -v
```

### Run the 100-input SQLi & false-positive benchmark
Tests 50 SQL injection payloads across all 5 categories and 50 legitimate inputs containing apostrophes and special characters:
```bash
.venv\Scripts\python.exe scripts/run_eval.py
```

| Metric | Count | Rate |
|---|---:|---:|
| Attack inputs tested (tautologies, UNION SELECT, stacked, comments, time delays) | 50 | - |
| Attacks detected & blocked | 50 | 100.0% |
| Normal inputs tested (names like `O'Brien`, addresses, products, phones) | 50 | - |
| Normal inputs wrongly blocked (false positives) | 0 | 0.0% |

### Run the Before vs. After comparison script
Uses a local-only in-memory SQLite table (never imported by the app) to show how a string-concatenated query leaks the canary row while the protected pipeline blocks it:
```bash
.venv\Scripts\python.exe scripts/compare_before_after.py
```

---

## Production Deployment

A `render.yaml` blueprint and `Procfile` are included for cloud deployment (e.g., Render):

- **Start command**: `gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 2`
- **Health check endpoint**: `GET /health` → `{"status": "ok"}` (`200 OK`)
- **Required production environment variables**:
  - `FLASK_ENV=production`
  - `SESSION_COOKIE_SECURE=true`
  - `FLASK_SECRET_KEY` (64 hex chars — app refuses to start in production without it)
  - `AES_KEY_HEX` (64 hex chars)
  - `CAPABILITY_HMAC_KEY_HEX` (64 hex chars, distinct from `AES_KEY_HEX`)
  - `DATABASE_URL` (using the least-privilege `app_user` role with SSL)

---

## Contributing

Contributions are welcome! Whether you are adding new detection rules, improving UI accessibility, or expanding test coverage, please follow these steps and security invariants.

### How to Contribute
1. **Fork the repository** and clone your fork locally.
2. **Create a feature branch** from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```
3. **Make your changes** and add or update tests in `tests/`.
4. **Run the full test suite and benchmark** before pushing:
   ```bash
   .venv\Scripts\python.exe -m pytest -v
   .venv\Scripts\python.exe scripts/run_eval.py
   ```
5. **Commit and push** your branch, then **open a Pull Request** describing what changed, why, and how you verified it.

### Security Invariants (Required for All PRs)
- **No dynamic SQL**: Never build SQL strings with f-strings, `+`, or `.format()`. Add all SQL statements to `app/queries.py` under a `Q_*` constant using `%s` placeholders.
- **Enforce RBAC + Capability Codes**: Protect new routes with `@login_required` or `@roles_required(...)` and wrap database operations with `issue_capability` / `verify_and_consume_capability`.
- **XSS & CSRF Safety**: Include `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">` in every HTML form and never render user-controlled data with Jinja's `|safe`.
- **No Secret or Error Leaks**: Never log passwords, encryption keys, or raw database exceptions to the UI.
- **Keep `.env` out of Git**: Never commit `.env`, credentials, or real database dumps.
