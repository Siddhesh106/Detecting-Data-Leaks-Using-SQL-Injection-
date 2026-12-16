# Detecting Data Leaks Using SQL Injection

A Flask + PostgreSQL web application that **prevents**, **detects**, and **logs** SQL injection attempts and data leaks.

## Security Architecture

- **Parameterized Queries Only**: All SQL statements live in `app/queries.py` with fixed query IDs (`Q_*`) and `%s` parameters.
- **Argon2id Passwords**: Passwords are hashed with `argon2-cffi` (`PasswordHasher`).
- **AES-256-GCM Field Encryption**: User `phone` and `address` are encrypted using `cryptography`'s `AESGCM` with a fresh 12-byte random nonce on every save and a 32-byte `AES_KEY_HEX` from `.env`.
- **Least-Privilege Database Role**: Setup uses `OWNER_DATABASE_URL`; the running app connects as `app_user` (`SELECT`, `INSERT`, `UPDATE` only — no `DELETE`, `DROP`, or `ALTER`).
- **Layer 1 (Input Validation & SQLi Detection)**: Validates type, length, and format, and detects tautologies, `UNION SELECT`, stacked queries, comment sequences, and time delays. Ordinary text like `O'Brien` passes, and passwords are never pattern-checked.
- **Layer 2 (Capability Codes)**: Protected queries require an HMAC-SHA256 signed capability code (`user_id`, `role`, `query_id`, 2-minute expiry, one-time `nonce` stored in `used_nonces`) signed with a separate `CAPABILITY_HMAC_KEY_HEX`.
- **Leak Detection & Alerting**: Logs blocked requests in `security_events` (never passwords or keys) and raises alerts in `security_alerts` for 5 blocked requests from one IP in 10 minutes, query results over 50 rows, or any result containing the fake `canary` record.

---

## Setup

1. **Create a virtual environment and install dependencies**
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

2. **Configure environment variables**
   Copy `.env.example` to `.env` and fill in your values:
   ```powershell
   copy .env.example .env
   ```
   Generate three separate 64-hex-character keys:
   ```powershell
   .venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `FLASK_SECRET_KEY`, `AES_KEY_HEX`, `CAPABILITY_HMAC_KEY_HEX`, `DATABASE_URL` (`app_user`), `OWNER_DATABASE_URL`, and `APP_DB_PASSWORD`.

3. **Initialize the database**
   ```powershell
   .venv\Scripts\python.exe scripts/setup_db.py
   ```

4. **Create an admin user (CLI only)**
   ```powershell
   .venv\Scripts\python.exe scripts/create_admin.py --username admin1
   ```

---

## Running Locally & Testing

Start the local server (on Windows, use Flask's server; `gunicorn` is for Linux deployment):
```powershell
.venv\Scripts\python.exe -m flask --app wsgi run
```

Run the test suite:
```powershell
.venv\Scripts\python.exe -m pytest -v
```

---

## Access Over the Internet (Lightweight Options)

### Option 1: Instant Public URL from Your Laptop (No Installs)
Windows 10/11 includes `ssh.exe`. With the Flask app running on port `5000`, open a second terminal and run:
```powershell
ssh -R 80:127.0.0.1:5000 nokey@localhost.run
```
It will print a public `https://...lhr.life` URL that forwards directly to your running app.

### Option 2: Free Cloud Deployment (Render)
A `render.yaml` and `Procfile` are included. Push this repo to GitHub (`.env` is gitignored), create a **New Blueprint** or **Web Service** on Render, and set `FLASK_SECRET_KEY`, `AES_KEY_HEX`, `CAPABILITY_HMAC_KEY_HEX`, and `DATABASE_URL` in Render's Environment settings.
```bash
gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 2
```

---

## 5-Minute Demo Walkthrough

1. **Register & Encrypt Profile (1 min)**:
   - Open `/register`, create a normal user, and save a phone number and address (e.g., `12 O'Brien St`).
   - Show the `users` table in PostgreSQL: `password_hash` starts with `$argon2id$`, and `phone_cipher` / `address_cipher` are unreadable bytes.
2. **Ordinary Text vs. SQL Injection (1.5 min)**:
   - In **Search Products**, search for `O'Brien` -> passes normally.
   - Search for `' OR 1=1 --` or `1 UNION SELECT username, password_hash FROM users` -> blocked with `400` and logged to `security_events`.
   - Submit 5 blocked requests -> triggers a `HIGH_BLOCK_RATE` alert.
3. **Admin Security Dashboard (1 min)**:
   - Log in as `admin1` and open `/admin/events` to show the `HIGH_BLOCK_RATE` alert and blocked request logs.
4. **Layer 2 Capability Code Demo (1.5 min)**:
   - Open `/admin/demo` to view a fresh HMAC-SHA256 capability code.
   - Click **Submit Unchanged** -> `ALLOWED`.
   - Click **Submit Altered** -> `REJECTED` (invalid signature).
   - Click **Submit Reused** -> `REJECTED` (nonce already used).

---

## Evaluation Results (50 Attacks + 50 Normal Inputs)

Run `.venv\Scripts\python.exe scripts/run_eval.py`:

| Metric | Count | Rate |
|---|---:|---:|
| Attack inputs tested (tautologies, UNION SELECT, stacked, comments, time delays) | 50 | - |
| Attacks detected & blocked | 50 | 100.0% |
| Normal inputs tested (names like `O'Brien`, addresses, products, phones) | 50 | - |
| Normal inputs wrongly blocked (false positives) | 0 | 0.0% |

---

## Before vs. After Comparison (Local-Only Demo)

Run `.venv\Scripts\python.exe scripts/compare_before_after.py` to compare a local-only, in-memory SQLite vulnerable query (never deployed) against the protected app on identical attack payloads.

## Future Scope

- Machine learning-based SQL injection anomaly detector trained on HTTP query logs.
