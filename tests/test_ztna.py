"""
Automated Test Suite for SECUREGATE – Zero Trust Network Access Gateway.
Tests authentication, password hashing, MFA OTPs, device trust,
three-way Zero Trust policy decisions, RBAC, session revocation,
audit logs/alerts, and production safety.
"""

import gc
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from database.db import close_db


class SecureGateZTNATestCase(unittest.TestCase):
    """End-to-end integration tests using an isolated temporary SQLite database."""

    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.db_fd)
        self.db_fd = None

        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_PATH": self.db_path,
                "IS_PRODUCTION": False,
                "DEMO_MODE": True,
                "SECRET_KEY": "test-secret-key-securegate",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            close_db()

        self.client = None
        self.app = None
        gc.collect()

        for suffix in ("", "-journal", "-wal", "-shm"):
            target = f"{self.db_path}{suffix}"
            if not os.path.exists(target):
                continue
            for attempt in range(5):
                try:
                    os.remove(target)
                    break
                except PermissionError:
                    gc.collect()
                    time.sleep(0.05)
                    if attempt == 4:
                        raise

    def _get_csrf(self, path="/login", client=None):
        c = client or self.client
        resp = c.get(path)
        html = resp.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, f"CSRF token not found on {path}")
        return match.group(1)

    def _login_and_pass_mfa(self, username, password, client=None):
        c = client or self.client
        csrf = self._get_csrf("/login", client=c)
        resp = c.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": username,
                "password": password,
                "platform_hint": "TestWin32",
                "screen_hint": "1920x1080",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        otp_match = re.search(r"Temporary OTP Code:\s*<code[^>]*>(\d{6})</code>", html)
        self.assertIsNotNone(otp_match, "Expected demo OTP on MFA screen")
        otp_code = otp_match.group(1)

        csrf_mfa = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)
        mfa_resp = c.post(
            "/mfa-verify",
            data={"csrf_token": csrf_mfa, "otp_code": otp_code},
            follow_redirects=True,
        )
        self.assertEqual(mfa_resp.status_code, 200)
        return mfa_resp

    def test_passwords_are_hashed_not_plaintext(self):
        with closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = 'admin'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertNotEqual(row[0], "Admin@1234")
        self.assertTrue(":" in row[0])

    def test_unauthenticated_access_blocked(self):
        resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_registration_and_mfa_flow(self):
        csrf = self._get_csrf("/register")
        resp = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "username": "student01",
                "full_name": "Student Tester",
                "email": "student01@securegate.local",
                "password": "Password123",
                "confirm_password": "Password123",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Registration successful", resp.data)

        dash = self._login_and_pass_mfa("student01", "Password123")
        self.assertIn(b"Student Tester", dash.data)

    def test_invalid_otp_rejected(self):
        csrf = self._get_csrf("/login")
        resp = self.client.post(
            "/login",
            data={"csrf_token": csrf, "username": "employee", "password": "Employee@1234"},
            follow_redirects=True,
        )
        html = resp.get_data(as_text=True)
        csrf_mfa = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)
        bad_resp = self.client.post(
            "/mfa-verify",
            data={"csrf_token": csrf_mfa, "otp_code": "000000"},
            follow_redirects=True,
        )
        self.assertIn(b"attempt(s) remaining", bad_resp.data)

    def test_production_mode_hides_otp(self):
        self.app.config["DEMO_MODE"] = False
        self.app.config["IS_PRODUCTION"] = True
        csrf = self._get_csrf("/login")
        resp = self.client.post(
            "/login",
            data={"csrf_token": csrf, "username": "employee", "password": "Employee@1234"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"Temporary OTP Code:", resp.data)

    def test_three_way_policy_decisions_and_revocation(self):
        # Login as employee -> device starts untrusted
        self._login_and_pass_mfa("employee", "Employee@1234")

        # 1. Untrusted device on allowed resource -> ADDITIONAL VERIFICATION REQUIRED
        step_up_resp = self.client.get("/resource/company-documents")
        self.assertEqual(step_up_resp.status_code, 403)
        self.assertIn(b"ADDITIONAL VERIFICATION REQUIRED", step_up_resp.data)

        # User requests device verification -> status becomes pending_review
        csrf_req = self._get_csrf("/devices")
        req_resp = self.client.post(
            "/devices/request-verification",
            data={"csrf_token": csrf_req},
            follow_redirects=True,
        )
        self.assertIn(b"pending_review", req_resp.data)

        # 2. Insufficient role on Financial Records -> ACCESS DENIED
        deny_resp = self.client.get("/resource/financial-records")
        self.assertEqual(deny_resp.status_code, 403)
        self.assertIn(b"ACCESS DENIED", deny_resp.data)

        # 3. Non-admin blocked from Admin Dashboard -> 403 with clean reason
        admin_block = self.client.get("/admin/dashboard")
        self.assertEqual(admin_block.status_code, 403)
        self.assertIn(b"Administrator role required", admin_block.data)

        # 4. 404 renders friendly error decision
        not_found_resp = self.client.get("/nonexistent-endpoint")
        self.assertEqual(not_found_resp.status_code, 404)
        self.assertIn(b"NOT FOUND (404)", not_found_resp.data)

        # Logout employee
        csrf_out = self._get_csrf("/dashboard")
        self.client.post("/logout", data={"csrf_token": csrf_out})

        # Login as admin and trust employee's newly registered device
        self._login_and_pass_mfa("admin", "Admin@1234")
        with closing(sqlite3.connect(self.db_path)) as conn:
            dev_row = conn.execute(
                """
                SELECT d.id FROM devices d
                JOIN users u ON d.user_id = u.id
                WHERE u.username = 'employee'
                ORDER BY d.id DESC LIMIT 1
                """
            ).fetchone()
        csrf_admin = self._get_csrf("/admin/devices")
        self.client.post(
            f"/admin/devices/{dev_row[0]}/status",
            data={"csrf_token": csrf_admin, "trust_status": "trusted", "trust_level": "high"},
            follow_redirects=True,
        )

        # Logout admin & re-login as employee -> now ACCESS GRANTED
        csrf_out2 = self._get_csrf("/admin/dashboard")
        self.client.post("/logout", data={"csrf_token": csrf_out2})
        self._login_and_pass_mfa("employee", "Employee@1234")

        grant_resp = self.client.get("/resource/company-documents")
        self.assertEqual(grant_resp.status_code, 200)
        self.assertIn(b"ZTNA ACCESS GRANTED", grant_resp.data)

        # Admin revokes device -> immediate ACCESS DENIED on next check
        admin_client = self.app.test_client()
        self._login_and_pass_mfa("admin", "Admin@1234", client=admin_client)
        csrf_rev = self._get_csrf("/admin/devices", client=admin_client)
        admin_client.post(
            f"/admin/devices/{dev_row[0]}/status",
            data={"csrf_token": csrf_rev, "trust_status": "revoked", "trust_level": "low"},
            follow_redirects=True,
        )
        revoked_resp = self.client.get("/resource/company-documents")
        self.assertEqual(revoked_resp.status_code, 403)
        self.assertIn(b"ACCESS DENIED", revoked_resp.data)

    def test_admin_session_termination_and_policy_controls(self):
        emp_client = self.app.test_client()
        admin_client = self.app.test_client()

        # Employee logs in
        self._login_and_pass_mfa("employee", "Employee@1234", client=emp_client)
        self.assertEqual(emp_client.get("/dashboard").status_code, 200)

        # Admin logs in and promotes employee -> analyst, grants explicit Financial Records, and inspects logs
        self._login_and_pass_mfa("admin", "Admin@1234", client=admin_client)
        with closing(sqlite3.connect(self.db_path)) as conn:
            emp_id = conn.execute("SELECT id FROM users WHERE username = 'employee'").fetchone()[0]
            fin_id = conn.execute("SELECT id FROM resources WHERE slug = 'financial-records'").fetchone()[0]
            sess_id = conn.execute(
                "SELECT id FROM active_sessions WHERE user_id = ? AND is_active = 1 ORDER BY id DESC LIMIT 1",
                (emp_id,),
            ).fetchone()[0]
            alert_id = conn.execute(
                "SELECT id FROM security_alerts WHERE is_resolved = 0 ORDER BY id ASC LIMIT 1"
            ).fetchone()[0]

        csrf_u = self._get_csrf("/admin/users", client=admin_client)
        admin_client.post(
            f"/admin/users/{emp_id}/role",
            data={"csrf_token": csrf_u, "role": "analyst"},
            follow_redirects=True,
        )
        admin_client.post(
            "/admin/permissions/update",
            data={"csrf_token": csrf_u, "user_id": emp_id, "resource_id": fin_id, "policy_mode": "allow"},
            follow_redirects=True,
        )

        # Resolve an alert & filter logs
        csrf_l = self._get_csrf("/admin/logs", client=admin_client)
        res_alert = admin_client.post(
            f"/admin/alerts/{alert_id}/resolve",
            data={"csrf_token": csrf_l},
            follow_redirects=True,
        )
        self.assertIn(b"marked as resolved", res_alert.data)
        self.assertEqual(admin_client.get("/admin/logs?status=INFO&username=admin").status_code, 200)

        # Admin terminates employee's active session
        csrf_d = self._get_csrf("/admin/dashboard", client=admin_client)
        admin_client.post(
            f"/admin/sessions/{sess_id}/revoke",
            data={"csrf_token": csrf_d},
            follow_redirects=True,
        )

        # Employee's next request must be blocked & redirected to login!
        kicked_resp = emp_client.get("/dashboard", follow_redirects=False)
        self.assertEqual(kicked_resp.status_code, 302)
        self.assertIn("/login", kicked_resp.headers["Location"])


if __name__ == "__main__":
    unittest.main()
