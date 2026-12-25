"""
Security audit logging and automated alert engine.
Records authentication events, MFA checks, and ZTNA access decisions in SQLite.
"""

from flask import current_app, request
from database.db import execute_db, query_one


def get_client_ip():
    """Extract client IP address safely."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def log_security_event(
    user_id,
    username,
    event_type,
    status,
    reason,
    resource_name="-",
    ip_address=None,
    device_info=None,
):
    """Insert an audit log record into security_logs."""
    ip = ip_address or get_client_ip()
    dev = device_info or (request.headers.get("User-Agent", "Unknown")[:120])
    execute_db(
        """
        INSERT INTO security_logs (
            user_id, username, event_type, resource_name,
            ip_address, device_info, status, reason
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, username, event_type, resource_name, ip, dev, status, reason),
    )


def create_security_alert(severity, title, description, user_id=None, ip_address=None):
    """Create a security alert for SOC/Admin review."""
    ip = ip_address or get_client_ip()
    execute_db(
        """
        INSERT INTO security_alerts (severity, title, description, user_id, ip_address)
        VALUES (?, ?, ?, ?, ?)
        """,
        (severity, title, description, user_id, ip),
    )


def check_failed_login_threshold(user_id, username, ip_address):
    """
    Detect repeated failed logins within the last 15 minutes
    and raise an automated security alert when the threshold is reached.
    """
    threshold = current_app.config.get("FAILED_LOGIN_ALERT_THRESHOLD", 3)
    row = query_one(
        """
        SELECT COUNT(*) AS cnt
        FROM security_logs
        WHERE username = ?
          AND event_type IN ('LOGIN_FAILED', 'MFA_FAILED')
          AND timestamp >= datetime('now', '-15 minutes')
        """,
        (username,),
    )
    if row and row["cnt"] >= threshold:
        existing_alert = query_one(
            """
            SELECT id FROM security_alerts
            WHERE user_id IS ?
              AND title = 'Brute-Force / Repeated Failed Logins'
              AND is_resolved = 0
              AND created_at >= datetime('now', '-15 minutes')
            """,
            (user_id,),
        )
        if not existing_alert:
            create_security_alert(
                severity="HIGH",
                title="Brute-Force / Repeated Failed Logins",
                description=(
                    f"Detected {row['cnt']} failed authentication attempts for account "
                    f"'{username}' from IP {ip_address} in the last 15 minutes."
                ),
                user_id=user_id,
                ip_address=ip_address,
            )
