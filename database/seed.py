"""
Database seeder for SECUREGATE – Zero Trust Network Access Gateway.
Populates demo users, protected resources, permissions, devices, sessions, logs, and alerts.
"""

import sqlite3
from contextlib import closing
from werkzeug.security import generate_password_hash


def seed_database(db_path):
    """Insert initial sample data if the users table is empty."""
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")

        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        if existing > 0:
            return

        # 1. Sample Users (Salted password hashing)
        sample_users = [
            (
                "admin",
                "Aarav Sharma (Security Admin)",
                "admin@securegate.local",
                generate_password_hash("Admin@1234"),
                "admin",
                1,
            ),
            (
                "analyst",
                "Priya Nair (SOC Analyst)",
                "analyst@securegate.local",
                generate_password_hash("Analyst@1234"),
                "analyst",
                1,
            ),
            (
                "employee",
                "Rohan Verma (Standard User)",
                "employee@securegate.local",
                generate_password_hash("Employee@1234"),
                "employee",
                1,
            ),
            (
                "contractor",
                "Meera Patel (External Contractor)",
                "contractor@securegate.local",
                generate_password_hash("Contractor@1234"),
                "employee",
                1,
            ),
        ]
        conn.executemany(
            """
            INSERT INTO users (username, full_name, email, password_hash, role, is_active)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            sample_users,
        )

        user_map = {
            row["username"]: row["id"]
            for row in conn.execute("SELECT id, username FROM users").fetchall()
        }

        # 2. Sample Protected Resources
        sample_resources = [
            (
                "Employee Portal",
                "employee-portal",
                "Workspace",
                "Internal employee directory, HR announcements, IT helpdesk, and company policies.",
                "employee",
                1,
                "Low",
                "/vault/employee-portal",
                '{"service": "hr-portal-v2", "classification": "INTERNAL", "active_bulletins": 4, "zero_trust_pep": "ENFORCED"}',
            ),
            (
                "Company Documents",
                "company-documents",
                "Enterprise Docs",
                "Confidential architecture blueprints, ISO 27001 compliance handbooks, and project SOPs.",
                "employee",
                1,
                "Medium",
                "/vault/company-documents",
                '{"service": "dms-vault-01", "documents": ["ISO27001_Policy.pdf", "ZTNA_Architecture_Spec.docx", "Incident_Response_Playbook.pdf"], "encryption": "AES-256"}',
            ),
            (
                "Internal Database",
                "internal-database",
                "Data Infrastructure",
                "Private SQL cluster query gateway, schema telemetry, and customer metadata backups.",
                "analyst",
                1,
                "High",
                "/vault/internal-database",
                '{"service": "db-cluster-prod", "engine": "PostgreSQL 16", "replicas": 3, "row_level_security": "ACTIVE", "audit_logging": "ENABLED"}',
            ),
            (
                "Financial Records",
                "financial-records",
                "Finance & Treasury",
                "Restricted quarterly balance sheets, payroll ledgers, and executive treasury approvals.",
                "admin",
                1,
                "Critical",
                "/vault/financial-records",
                '{"service": "fin-ledger-tier0", "fiscal_quarter": "Q4-2026", "classification": "TOP_SECRET_FINANCE", "compliance": "SOX / Zero Trust"}',
            ),
        ]
        conn.executemany(
            """
            INSERT INTO resources (
                name, slug, category, description, min_role,
                require_trusted_device, sensitivity_level, endpoint_url, sample_payload
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_resources,
        )

        res_map = {
            row["slug"]: row["id"]
            for row in conn.execute("SELECT id, slug FROM resources").fetchall()
        }

        # 3. Sample Explicit User Permissions
        sample_permissions = [
            (user_map["employee"], res_map["employee-portal"], 1, user_map["admin"]),
            (user_map["employee"], res_map["company-documents"], 1, user_map["admin"]),
            (user_map["analyst"], res_map["employee-portal"], 1, user_map["admin"]),
            (user_map["analyst"], res_map["company-documents"], 1, user_map["admin"]),
            (user_map["analyst"], res_map["internal-database"], 1, user_map["admin"]),
            # Contractor is explicitly blocked from Company Documents
            (user_map["contractor"], res_map["employee-portal"], 1, user_map["admin"]),
            (user_map["contractor"], res_map["company-documents"], 0, user_map["admin"]),
        ]
        conn.executemany(
            """
            INSERT INTO user_permissions (user_id, resource_id, can_access, granted_by)
            VALUES (?, ?, ?, ?)
            """,
            sample_permissions,
        )

        # 4. Sample Registered Devices
        sample_devices = [
            (
                user_map["admin"],
                "seed-fp-admin-01",
                "Admin SOC Workstation (Edge / Windows 11)",
                "Microsoft Edge",
                "Windows 10/11",
                "Win32",
                "127.0.0.1",
                "high",
                "trusted",
                0,
                "system-seed",
            ),
            (
                user_map["analyst"],
                "seed-fp-analyst-01",
                "SOC Analyst Laptop (Firefox / Linux)",
                "Mozilla Firefox",
                "Linux",
                "Linux x86_64",
                "10.14.22.8",
                "high",
                "trusted",
                0,
                "admin",
            ),
            (
                user_map["employee"],
                "seed-fp-employee-unknown-01",
                "Unknown Personal Tablet (Chrome / Android)",
                "Google Chrome",
                "Android",
                "Linux armv8l",
                "192.168.1.44",
                "low",
                "untrusted",
                1,
                None,
            ),
            (
                user_map["contractor"],
                "seed-fp-contractor-revoked-01",
                "Revoked External Endpoint (Safari / macOS)",
                "Apple Safari",
                "macOS",
                "MacIntel",
                "172.16.88.19",
                "low",
                "revoked",
                1,
                "admin",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO devices (
                user_id, device_fingerprint, device_name, browser, os_name,
                platform_hint, ip_address, trust_level, trust_status, is_flagged, verified_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_devices,
        )

        # 5. Sample Security Logs
        sample_logs = [
            (
                user_map["admin"],
                "admin",
                "LOGIN_SUCCESS",
                "-",
                "127.0.0.1",
                "Edge / Windows 11",
                "SUCCESS",
                "Credentials verified; MFA OTP challenge issued.",
                "datetime('now', '-4 hours')",
            ),
            (
                user_map["analyst"],
                "analyst",
                "MFA_VERIFIED",
                "-",
                "10.14.22.8",
                "Firefox / Linux",
                "SUCCESS",
                "6-digit temporary OTP verified successfully.",
                "datetime('now', '-3 hours')",
            ),
            (
                user_map["analyst"],
                "analyst",
                "POLICY_EVALUATION",
                "Internal Database",
                "10.14.22.8",
                "Firefox / Linux",
                "GRANTED",
                "ACCESS GRANTED: Identity + MFA + Trusted Device + Analyst Role satisfied.",
                "datetime('now', '-2 hours')",
            ),
            (
                user_map["employee"],
                "employee",
                "POLICY_EVALUATION",
                "Company Documents",
                "192.168.1.44",
                "Chrome / Android",
                "STEP_UP",
                "ADDITIONAL VERIFICATION REQUIRED: Device trust status is 'untrusted' (flagged unknown endpoint).",
                "datetime('now', '-75 minutes')",
            ),
            (
                user_map["contractor"],
                "contractor",
                "LOGIN_FAILED",
                "-",
                "172.16.88.19",
                "Safari / macOS",
                "FAILED",
                "Invalid password attempt.",
                "datetime('now', '-45 minutes')",
            ),
            (
                user_map["contractor"],
                "contractor",
                "POLICY_EVALUATION",
                "Financial Records",
                "172.16.88.19",
                "Safari / macOS",
                "DENIED",
                "ACCESS DENIED: Revoked device and insufficient role (requires 'admin').",
                "datetime('now', '-20 minutes')",
            ),
        ]
        for uid, uname, ev, res, ip, dev, st, reason, ts_expr in sample_logs:
            conn.execute(
                f"""
                INSERT INTO security_logs (
                    user_id, username, event_type, resource_name,
                    ip_address, device_info, status, reason, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, {ts_expr})
                """,
                (uid, uname, ev, res, ip, dev, st, reason),
            )

        # 6. Sample Security Alerts
        sample_alerts = [
            (
                "HIGH",
                "Unknown Endpoint Flagged During Resource Request",
                "User 'employee' triggered ADDITIONAL VERIFICATION REQUIRED on 'Company Documents' from an untrusted Android device.",
                user_map["employee"],
                "192.168.1.44",
                0,
            ),
            (
                "CRITICAL",
                "Unauthorized Tier-0 Access Attempt on Financial Records",
                "User 'contractor' attempted to open 'Financial Records' from a revoked macOS device.",
                user_map["contractor"],
                "172.16.88.19",
                0,
            ),
            (
                "MEDIUM",
                "Repeated Authentication Failures",
                "Multiple failed password attempts logged for user 'contractor'.",
                user_map["contractor"],
                "172.16.88.19",
                1,
            ),
        ]
        conn.executemany(
            """
            INSERT INTO security_alerts (severity, title, description, user_id, ip_address, is_resolved)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            sample_alerts,
        )

        conn.commit()
