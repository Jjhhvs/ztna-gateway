-- SECUREGATE - Zero Trust Network Access (ZTNA) Gateway - SQLite Schema

PRAGMA foreign_keys = ON;

-- 1. Users table: stores identity and role-based access attributes
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'employee')) DEFAULT 'employee',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 2. Devices table: tracks registered devices, trust levels, and simulated posture
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    device_fingerprint TEXT NOT NULL,
    device_name TEXT NOT NULL,
    browser TEXT NOT NULL,
    os_name TEXT NOT NULL,
    platform_hint TEXT DEFAULT 'Unknown',
    ip_address TEXT NOT NULL,
    trust_level TEXT NOT NULL CHECK (trust_level IN ('high', 'medium', 'low')) DEFAULT 'low',
    trust_status TEXT NOT NULL CHECK (trust_status IN ('trusted', 'untrusted', 'pending_review', 'revoked')) DEFAULT 'untrusted',
    is_flagged INTEGER NOT NULL DEFAULT 1,
    verified_by TEXT DEFAULT NULL,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (user_id, device_fingerprint),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- 3. Active Sessions table: real-time session tracking for SOC dashboard
CREATE TABLE IF NOT EXISTS active_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_token TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    device_id INTEGER,
    ip_address TEXT NOT NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_activity TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE SET NULL
);

-- 4. OTP Codes table: stores hashed temporary MFA codes
CREATE TABLE IF NOT EXISTS otp_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    is_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- 5. Protected Resources table: private enterprise assets guarded by SECUREGATE
CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    min_role TEXT NOT NULL CHECK (min_role IN ('employee', 'analyst', 'admin')) DEFAULT 'employee',
    require_trusted_device INTEGER NOT NULL DEFAULT 1,
    sensitivity_level TEXT NOT NULL CHECK (sensitivity_level IN ('Low', 'Medium', 'High', 'Critical')) DEFAULT 'Medium',
    endpoint_url TEXT NOT NULL,
    sample_payload TEXT NOT NULL
);

-- 6. User Resource Permissions table: explicit per-user allow/deny policy overrides
CREATE TABLE IF NOT EXISTS user_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    resource_id INTEGER NOT NULL,
    can_access INTEGER NOT NULL DEFAULT 1,
    granted_by INTEGER,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (user_id, resource_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (resource_id) REFERENCES resources (id) ON DELETE CASCADE,
    FOREIGN KEY (granted_by) REFERENCES users (id) ON DELETE SET NULL
);

-- 7. Security Logs table: timestamped audit trail of auth, MFA, and policy decisions
CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    resource_name TEXT DEFAULT '-',
    ip_address TEXT NOT NULL,
    device_info TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'FAILED', 'GRANTED', 'DENIED', 'STEP_UP', 'INFO')),
    reason TEXT NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
);

-- 8. Security Alerts table: threat detections and suspicious activity alerts
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    user_id INTEGER,
    ip_address TEXT DEFAULT '0.0.0.0',
    is_resolved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    resolved_at TEXT DEFAULT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
);
