# SECUREGATE — Zero Trust Network Access (ZTNA) Gateway

![Python](https://img.shields.io/badge/Python-3.10%2B-0099ff?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-00f2fe?style=flat-square&logo=flask&logoColor=black)
![SQLite](https://img.shields.io/badge/Database-SQLite3-0c162b?style=flat-square&logo=sqlite&logoColor=00f2fe)
![Principle](https://img.shields.io/badge/Zero%20Trust-Never%20Trust%2C%20Always%20Verify-10b981?style=flat-square)

**SECUREGATE** is a full-stack cybersecurity web application implementing a **Zero Trust Network Access (ZTNA) Gateway**. Guided by the core security principle ***"Never Trust, Always Verify"***, SECUREGATE continuously evaluates **user identity**, **multi-factor authentication (MFA)**, **device trust posture**, and **role/policy permissions** before granting access to private enterprise resources.

Built as a clean, demonstrable **B.Sc. Cyber Security** capstone and internship portfolio project with a dark Security Operations Center (SOC) UI.

---

## Key Features

1. **Authentication Center & Session Security**
   * User registration with server-side input validation and client-side password strength meter.
   * Salted password hashing via `werkzeug.security` (never stored in plaintext).
   * Secure `HttpOnly`, `SameSite=Lax` session cookies, CSRF protection on all state-changing routes, and real-time session tracking in SQLite (`active_sessions`).
   * Administrators can terminate live user sessions from the SOC Dashboard, immediately invalidating access on the user's next request.
2. **Multi-Factor Authentication (MFA)**
   * Cryptographically random 6-digit temporary OTPs generated with Python's `secrets` module.
   * OTPs are stored hashed in SQLite with a 5-minute TTL and a 5-attempt lockout threshold.
   * `DEMO_MODE` is strictly disabled when `ZTNA_ENV=production` so OTP codes are never exposed to the browser in production.
3. **Zero Trust Policy Decision Engine (`ACCESS GRANTED` / `ACCESS DENIED` / `ADDITIONAL VERIFICATION REQUIRED`)**
   * Every protected resource request is intercepted by the Policy Enforcement Point (PEP) and evaluated across four independent pillars:
     1. User Identity & Active Account Status
     2. Session & MFA Verification Status
     3. Role Hierarchy (`employee` < `analyst` < `admin`) & Explicit Per-User Resource Policies
     4. Simulated Device-Trust Posture & Trust Level (`low`, `medium`, `high`)
4. **Device Trust Management *(Simulated Academic Check)***
   * Fingerprints browser `User-Agent` and client hints (`navigator.platform`, screen resolution) using SHA-256.
   * Automatically flags unknown endpoints as `untrusted` (`low` trust level) until an administrator reviews and approves them (`trusted` / `revoked`).
   * Clearly labeled in the UI and code as an academic simulation of enterprise mTLS/MDM device attestation.
5. **Protected Resource Center**
   * Guards four realistic internal enterprise resources: **Employee Portal**, **Company Documents**, **Internal Database**, and **Financial Records**.
6. **Security Operations (SOC) Dashboard & Real-Time Monitoring**
   * Live SQLite metrics: total users, active sessions, successful/failed authentications, blocked/step-up requests, and device trust distribution.
   * Zero-dependency HTML5 Canvas bar & donut charts (`static/js/charts.js`).
   * Automated brute-force / anomaly alert generation, timestamped audit logs (`security_logs`), and filterable admin monitoring console.

---

## Technologies Used

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend** | Python 3, Flask 3.x | Modular web server, blueprints, RBAC decorators, Policy Enforcement Point |
| **Security** | `werkzeug.security`, `secrets`, `hashlib` | Salted password/OTP hashing, CSRF tokens, SHA-256 device fingerprinting |
| **Database** | SQLite 3 (`sqlite3`) | Parameterized relational persistence across 8 security tables |
| **Frontend** | HTML5 (Jinja2), CSS3, Vanilla JavaScript | Dark-navy glassmorphism SOC interface, responsive sidebar, password meter |
| **Charts** | HTML5 Canvas (`charts.js`) | Offline-capable interactive telemetry charts |
| **Testing** | Python `unittest` + Flask Test Client | Automated end-to-end security, policy, and session revocation test suite |

---

## System Architecture

```text
+-------------------------------------------------------------------+
|                        Client Web Browser                         |
|  (Credentials + OTP + Simulated Browser/OS Posture Hints via JS)  |
+---------------------------------+---------------------------------+
                                  | HTTP / HTTPS Request
                                  v
+-------------------------------------------------------------------+
|               Flask Policy Enforcement Point (PEP)                |
|         routes/auth_routes.py | user_routes.py | admin_routes.py  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|             Zero Trust Policy Decision Point (PDP)                |
|                     security/ztna_engine.py                       |
|                                                                   |
|  [1] Identity & Active Session Check (security/auth.py)           |
|  [2] 6-Digit OTP MFA Verification (security/auth.py)              |
|  [3] Role Hierarchy & Explicit Policy Overrides (SQLite)          |
|  [4] Simulated Device-Trust Posture (security/device_trust.py)    |
+--------+------------------------+------------------------+--------+
         |                        |                        |
   ACCESS GRANTED      ADDITIONAL VERIFICATION       ACCESS DENIED
         |                    REQUIRED                     |
         v                        |                        v
[ Protected Resource ]            +------> [ Policy Block Screen ]
         |                                                 |
         +------------------> [ Audit Logger & Alerts ] <--+
                               security/logger.py
                                        |
                                        v
                          [ SQLite Relational Database ]
                            database/ztna_gateway.db
```

---

## Project Folder Structure

```text
ztna-gateway/
├── app.py                      # Flask app factory, error handlers, entry point
├── config.py                   # Security configs, session flags, OTP TTL, DEMO_MODE
├── requirements.txt            # Python dependencies (Flask, Werkzeug)
├── .gitignore                  # Excludes .venv, __pycache__, and runtime SQLite DBs
├── README.md                   # Documentation, setup guide, and viva walkthrough
├── database/
│   ├── schema.sql              # 8-table SQLite schema
│   ├── db.py                   # Parameterized SQLite connection helpers
│   └── seed.py                 # Demo users, resources, devices, logs, alerts
├── security/
│   ├── auth.py                 # Hashing, CSRF, OTP lifecycle, session & RBAC checks
│   ├── device_trust.py         # Simulated browser/OS fingerprinting & posture tracking
│   ├── ztna_engine.py          # Zero Trust 3-way Policy Decision Engine
│   └── logger.py               # Security audit log writer & brute-force alert detector
├── routes/
│   ├── auth_routes.py          # /register, /login, /mfa-verify, /mfa-resend, /logout
│   ├── user_routes.py          # /dashboard, /devices, /devices/request-verification, /resource/<slug>
│   └── admin_routes.py         # /admin/dashboard, /admin/users, /admin/devices, /admin/logs
├── templates/                  # Dark-navy / neon-cyan HTML5 Jinja2 templates
├── static/
│   ├── css/style.css           # Glassmorphism SOC theme & responsive layout
│   └── js/
│       ├── main.js             # Posture collector, password meter, table filter
│       └── charts.js           # HTML5 Canvas telemetry charts
└── tests/
    └── test_ztna.py            # Automated security & policy integration tests
```

---

## Installation & Execution Instructions

### Windows (PowerShell)

```powershell
# 1. Clone or navigate to the project directory
cd ztna-gateway

# 2. Create a Python virtual environment
python -m venv .venv

# 3. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 4. Install dependencies
pip install -r requirements.txt

# 5. Start the SECUREGATE Flask gateway
python app.py
```

### Linux / macOS

```bash
cd ztna-gateway
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **`http://127.0.0.1:5000`** in your browser. The SQLite database (`database/ztna_gateway.db`) is initialized and seeded automatically on first launch.

> **Production Note:** Set `ZTNA_ENV=production` and `ZTNA_SECRET_KEY=<strong-random-key>`. In production mode, temporary OTP codes are never displayed in the browser and `SESSION_COOKIE_SECURE` is enabled.

---

## Sample Demo Credentials

| Role | Username | Password | Default Access Scope |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@1234` | Full SOC Dashboard + All Protected Resources (after device trust approval) |
| **SOC Analyst** | `analyst` | `Analyst@1234` | Employee Portal, Company Documents, Internal Database |
| **Standard User** | `employee` | `Employee@1234` | Employee Portal, Company Documents |
| **Contractor** | `contractor` | `Contractor@1234` | Employee Portal (explicitly blocked from Company Documents) |

---

## Screenshots

> Add your captured UI screenshots under `docs/screenshots/` before pushing to GitHub, or showcase these live views during your internship/viva presentation:

| View | Preview Path | What It Demonstrates |
| :--- | :--- | :--- |
| **Gateway Login & MFA** | `docs/screenshots/01-login-mfa.png` | Dark-navy glassmorphism auth screen, salted login, and 6-digit OTP challenge |
| **User Portal & Resources** | `docs/screenshots/02-user-portal.png` | Identity profile, MFA badge, simulated device trust card, and 4 protected resources |
| **Policy Decision (`STEP-UP` / `DENIED`)** | `docs/screenshots/03-policy-block.png` | Four-pillar Zero Trust evaluation breakdown and device verification request |
| **SOC Admin Dashboard** | `docs/screenshots/04-soc-dashboard.png` | Live SQLite KPI cards, interactive Canvas charts, active session termination, and alerts |
| **Device Trust & Audit Logs** | `docs/screenshots/05-devices-logs.png` | Endpoint posture review (`Trust` / `Untrust` / `Revoke`) and filterable audit logs |

---

## Internship / Viva Demonstration Flow

1. **Authentication & MFA:** Sign in as `employee` (`Employee@1234`) and verify the 6-digit OTP. Notice the browser is registered automatically as an `untrusted` (`low` trust) endpoint.
2. **Additional Verification Required:** Attempt to open **Company Documents**. SECUREGATE returns `ADDITIONAL VERIFICATION REQUIRED` because the device is untrusted. Click **Submit Device for Admin Verification**.
3. **Access Denied (RBAC):** Attempt to open **Financial Records** as `employee`. SECUREGATE returns `ACCESS DENIED` and logs a `CRITICAL` security alert.
4. **Admin SOC & Device Approval:** Sign in as `admin` (`Admin@1234`) + OTP. Open **Device Verification** and mark `employee`'s device as **Trust (High)**. Inspect the **SOC Dashboard** charts, active sessions, and **Logs & Alerts**.
5. **Access Granted:** Log back in as `employee` and open **Company Documents** — all 4 pillars pass and SECUREGATE returns `ACCESS GRANTED`.

---

## Automated Tests

Run the full integration test suite (using isolated temporary SQLite databases):

```powershell
python -m unittest discover -s tests -v
```
