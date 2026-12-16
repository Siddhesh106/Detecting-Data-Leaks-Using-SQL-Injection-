# Detecting Data Leaks Using SQL Injection (LeakGuard)

A production-ready Flask + PostgreSQL web application that **prevents**, **detects**, and **logs** SQL injection attempts and unauthorized data leaks, featuring a role-based security operations console.

---

## Security Architecture

1. **Layer 1 — Input Validation & SQLi Pattern Detection** (`app/security/detector.py`)
   - Validates type, length, and format (e.g., phone regex) before any database query runs.
   - Scans inputs against compiled SQLi patterns (`tautology`, `union_select`, `stacked_query`, `comment_sequence`, `time_delay`) while allowing legitimate apostrophes like `O'Brien`.
   - Passwords are never run through SQLi pattern matching.
   - Blocked attempts are assigned a risk level (`Low`, `Medium`, `High`) and logged to `security_events`.

2. **Parameterized Queries Only** (`app/queries.py`)
   - All SQL statements live in a single registry (`QUERIES`) with fixed query IDs (`Q_*`) and `%s` placeholders. User input is never concatenated into SQL strings.

3. **Layer 2 — Signed Capability Codes** (`app/security/capability.py`)
   - Protected queries require an **HMAC-SHA256** signed capability token bound to `user_id`, `role`, `query_id`, a 2-minute expiration (`exp`), and a one-time `nonce` recorded in PostgreSQL (`used_nonces`).
   - Altered, expired, mismatched, or replayed tokens are rejected with `403 Forbidden`.

4. **Post-Query Leak Detection & Alerting** (`app/security/detector.py`)
   - **Excessive Rows (`EXCESSIVE_ROWS`)**: Blocks responses exceeding 50 rows.
   - **Canary Record Trap (`CANARY_RECORD_LEAK`)**: Blocks responses if a hidden canary row (`is_canary = TRUE`) ever appears in results.
   - **Brute-Force / Scan Escalation (`HIGH_BLOCK_RATE`)**: Raises an alert in `security_alerts` when an IP triggers 5 or more blocked requests within 10 minutes.

5. **Cryptography & Transport Hardening** (`app/security/crypto.py`, `app/__init__.py`, `app/config.py`)
   - Passwords hashed with **Argon2id** (`argon2-cffi`).
   - Sensitive profile fields (`phone`, `address`) encrypted with **AES-256-GCM** using a fresh random 12-byte nonce on every save.
   - Least-privilege database role (`app_user` with `SELECT`, `INSERT`, `UPDATE` only).
   - CSRF protection (`Flask-WTF`), rate limiting (`Flask-Limiter`), `ProxyFix`, `HttpOnly`/`SameSite`/`Secure` session cookies, and security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).

---

## Screens & Role-Based Access Control

| Screen | Route(s) | Allowed Roles | Purpose |
|---|---|---|---|
| **Sign in** | `/login` | Public | Split-screen authentication with generic error handling |
| **Profile** | `/profile`, `/dashboard` (Viewer) | Viewer, Analyst, Admin | View & update AES-256-GCM encrypted phone/address |
| **Product search** | `/products`, `/dashboard` (Viewer) | Viewer, Analyst, Admin | Parameterized catalog search with leak detection |
| **Security overview** | `/dashboard` | Analyst, Admin | 24h KPIs, hourly blocked chart, targeted pages, recent alerts |
| **Detection logs** | `/logs`, `/admin/events` | Analyst, Admin | Filterable, paginated event table + event detail inspector |
| **Reports** | `/reports`, `/admin/reports`, `/reports/csv` | Analyst, Admin | Daily trend chart, attack breakdown, Excel-safe CSV export |
| **Capability code demo** | `/demo`, `/admin/demo` | Admin | Interactive Layer 2 test (unchanged, altered, reused, expired) |
| **Users** | `/users`, `/admin/users` | Admin | Create accounts, change roles, enable/disable users |

---

## Project Structure

```text
app/
  __init__.py          # App factory, ProxyFix, security headers, error handlers
  config.py            # Env-based config & key validation
  db.py                # PostgreSQL connection helper
  queries.py           # Fixed-ID parameterized SQL registry
  routes/
    auth.py            # Login, register, logout, RBAC decorators
    user.py            # Profile, product search, security overview
    admin.py           # Logs, reports + CSV, user management, capability demo
  security/
    capability.py      # Layer 2 HMAC-SHA256 capability codes & nonce store
    crypto.py          # Argon2id hashing & AES-256-GCM encryption
    detector.py        # Layer 1 SQLi detection, risk scoring & leak alerts
  static/
    style.css          # Design system & responsive layout
  templates/           # Jinja2 server-rendered templates
scripts/
  setup_db.py          # Schema & seed initializer (owner DB role)
  create_admin.py      # CLI-only admin account creator
  run_eval.py          # 100-input SQLi & false-positive benchmark
  compare_before_after.py  # Local in-memory vulnerable vs. protected demo
sql/
  schema.sql           # PostgreSQL tables & indexes
  seed.sql             # Sample products & hidden canary record
tests/                 # Pytest unit & route integration suite
```

---

## Local Setup

1. **Create a virtual environment and install dependencies**
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

2. **Configure environment variables**
   ```powershell
   copy .env.example .env
   ```
   Generate three separate 64-hex-character keys:
   ```powershell
   .venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `FLASK_SECRET_KEY`, `AES_KEY_HEX`, `CAPABILITY_HMAC_KEY_HEX`, `DATABASE_URL` (`app_user`), `OWNER_DATABASE_URL`, and `APP_DB_PASSWORD` in `.env`.

3. **Initialize the database & create an admin user**
   ```powershell
   .venv\Scripts\python.exe scripts/setup_db.py
   .venv\Scripts\python.exe scripts/create_admin.py --username admin1
   ```

4. **Run the app**
   ```powershell
   .venv\Scripts\python.exe -m flask --app wsgi:app run --port 5000
   ```

5. **Run tests & benchmarks**
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   .venv\Scripts\python.exe scripts/run_eval.py
   .venv\Scripts\python.exe scripts/compare_before_after.py
   ```

---

## Production Deployment

A `render.yaml` and `Procfile` are included for cloud deployment:
- Start command: `gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 2`
- Health check endpoint: `/health` (`200 OK`)
- Required environment variables in production: `FLASK_ENV=production`, `SESSION_COOKIE_SECURE=true`, `FLASK_SECRET_KEY`, `AES_KEY_HEX`, `CAPABILITY_HMAC_KEY_HEX`, and `DATABASE_URL`.

---

## Contributing

Contributions are welcome! To keep the application secure and maintainable, please follow these guidelines:

1. **Fork & branch**: Create a feature branch from `main` (`git checkout -b feat/your-feature`).
2. **Follow the security invariants**:
   - Never build SQL strings via concatenation or f-strings—add parameterized queries to `app/queries.py` with a `Q_*` constant.
   - Protect any new DB-backed action with `issue_capability` / `verify_and_consume_capability` and `@roles_required(...)`.
   - Include `{{ csrf_token() }}` in all HTML forms and never use `|safe` on user-supplied data.
   - Never log plaintext passwords, encryption keys, or raw database errors.
3. **Add tests**: Cover new routes, RBAC rules, or detector patterns under `tests/` and ensure all tests pass:
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   ```
4. **Open a Pull Request**: Describe what changed, why, and how it was tested.
