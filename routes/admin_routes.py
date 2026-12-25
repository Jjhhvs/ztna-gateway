"""
Administrator Control Panel & Security Operations Center (SOC) Routes.
All routes enforce Identity + MFA + 'admin' role verification and CSRF validation.
"""

from flask import Blueprint, flash, redirect, render_template, request, url_for

from database.db import execute_db, query_all, query_one
from security.auth import admin_required, get_current_user, require_csrf
from security.device_trust import get_current_device_for_user
from security.logger import get_client_ip, log_security_event

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/dashboard")
@admin_required
def dashboard():
    """SOC Dashboard: live SQLite metrics, interactive charts, active sessions, logs, and alerts."""
    user = get_current_user()

    stats = {
        "total_users": query_one("SELECT COUNT(*) AS c FROM users")["c"],
        "active_sessions": query_one(
            "SELECT COUNT(*) AS c FROM active_sessions WHERE is_active = 1"
        )["c"],
        "login_success": query_one(
            "SELECT COUNT(*) AS c FROM security_logs WHERE event_type IN ('LOGIN_SUCCESS', 'MFA_VERIFIED') AND status = 'SUCCESS'"
        )["c"],
        "login_failed": query_one(
            "SELECT COUNT(*) AS c FROM security_logs WHERE event_type IN ('LOGIN_FAILED', 'MFA_FAILED')"
        )["c"],
        "trusted_devices": query_one(
            "SELECT COUNT(*) AS c FROM devices WHERE trust_status = 'trusted'"
        )["c"],
        "untrusted_devices": query_one(
            "SELECT COUNT(*) AS c FROM devices WHERE trust_status IN ('untrusted', 'pending_review', 'revoked')"
        )["c"],
        "granted_access": query_one(
            "SELECT COUNT(*) AS c FROM security_logs WHERE status = 'GRANTED'"
        )["c"],
        "denied_access": query_one(
            "SELECT COUNT(*) AS c FROM security_logs WHERE status IN ('DENIED', 'STEP_UP')"
        )["c"],
        "open_alerts": query_one(
            "SELECT COUNT(*) AS c FROM security_alerts WHERE is_resolved = 0"
        )["c"],
    }

    device_breakdown = {
        "trusted": stats["trusted_devices"],
        "untrusted": query_one(
            "SELECT COUNT(*) AS c FROM devices WHERE trust_status IN ('untrusted', 'pending_review')"
        )["c"],
        "revoked": query_one(
            "SELECT COUNT(*) AS c FROM devices WHERE trust_status = 'revoked'"
        )["c"],
    }

    active_sessions_list = query_all(
        """
        SELECT s.*, u.username, u.role, d.device_name, d.trust_status
        FROM active_sessions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN devices d ON s.device_id = d.id
        WHERE s.is_active = 1
        ORDER BY s.last_activity DESC
        LIMIT 8
        """
    )

    recent_logs = query_all(
        "SELECT * FROM security_logs ORDER BY timestamp DESC, id DESC LIMIT 10"
    )
    recent_alerts = query_all(
        """
        SELECT a.*, u.username
        FROM security_alerts a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.is_resolved ASC, a.created_at DESC, a.id DESC
        LIMIT 6
        """
    )

    return render_template(
        "admin_dashboard.html",
        user=user,
        stats=stats,
        device_breakdown=device_breakdown,
        active_sessions_list=active_sessions_list,
        recent_logs=recent_logs,
        recent_alerts=recent_alerts,
    )


@admin_bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@admin_required
def revoke_session(session_id):
    """Terminate an active session from the SOC dashboard."""
    require_csrf()
    admin_user = get_current_user()
    target = query_one(
        """
        SELECT s.*, u.username
        FROM active_sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.id = ?
        """,
        (session_id,),
    )
    if target:
        execute_db("UPDATE active_sessions SET is_active = 0 WHERE id = ?", (session_id,))
        log_security_event(
            user_id=admin_user["id"],
            username=admin_user["username"],
            event_type="ADMIN_SESSION_REVOKED",
            status="INFO",
            reason=f"Terminated active session #{session_id} for user '{target['username']}'.",
            ip_address=get_client_ip(),
        )
        flash(f"Terminated active session for '{target['username']}'.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/users")
@admin_required
def manage_users():
    """View registered users, change roles, and configure resource access policies."""
    admin_user = get_current_user()
    users = query_all(
        """
        SELECT u.*,
               (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS device_count,
               (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.trust_status = 'trusted') AS trusted_count
        FROM users u
        ORDER BY u.id ASC
        """
    )
    resources = query_all("SELECT * FROM resources ORDER BY id ASC")
    raw_perms = query_all("SELECT * FROM user_permissions")
    perm_map = {(p["user_id"], p["resource_id"]): p["can_access"] for p in raw_perms}

    return render_template(
        "admin_users.html",
        user=admin_user,
        users=users,
        resources=resources,
        perm_map=perm_map,
    )


@admin_bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def update_user_role(user_id):
    """Change a user's RBAC role."""
    require_csrf()
    admin_user = get_current_user()
    new_role = (request.form.get("role") or "").strip().lower()
    if new_role not in ("employee", "analyst", "admin"):
        flash("Invalid role specified.", "danger")
        return redirect(url_for("admin.manage_users"))

    target = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not target:
        flash("User not found.", "danger")
        return redirect(url_for("admin.manage_users"))

    if target["id"] == admin_user["id"] and new_role != "admin":
        flash("You cannot demote your own administrator account.", "warning")
        return redirect(url_for("admin.manage_users"))

    execute_db("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    log_security_event(
        user_id=admin_user["id"],
        username=admin_user["username"],
        event_type="ADMIN_ROLE_CHANGE",
        status="INFO",
        reason=f"Changed role of '{target['username']}' from '{target['role']}' to '{new_role}'.",
        ip_address=get_client_ip(),
    )
    flash(f"Updated role for '{target['username']}' to {new_role.upper()}.", "success")
    return redirect(url_for("admin.manage_users"))


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_user_active(user_id):
    """Enable or disable a user account."""
    require_csrf()
    admin_user = get_current_user()
    target = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not target:
        flash("User not found.", "danger")
        return redirect(url_for("admin.manage_users"))

    if target["id"] == admin_user["id"]:
        flash("You cannot deactivate your own administrator account.", "warning")
        return redirect(url_for("admin.manage_users"))

    new_state = 0 if target["is_active"] == 1 else 1
    execute_db("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
    if new_state == 0:
        execute_db("UPDATE active_sessions SET is_active = 0 WHERE user_id = ?", (user_id,))

    label = "ACTIVE" if new_state == 1 else "DISABLED"
    log_security_event(
        user_id=admin_user["id"],
        username=admin_user["username"],
        event_type="ADMIN_USER_STATUS",
        status="INFO",
        reason=f"Set account '{target['username']}' status to {label}.",
        ip_address=get_client_ip(),
    )
    flash(f"Account '{target['username']}' is now {label}.", "success")
    return redirect(url_for("admin.manage_users"))


@admin_bp.route("/permissions/update", methods=["POST"])
@admin_required
def update_permission():
    """Assign explicit allow, deny, or role-default policy for a user/resource pair."""
    require_csrf()
    admin_user = get_current_user()
    user_id = request.form.get("user_id", type=int)
    resource_id = request.form.get("resource_id", type=int)
    policy_mode = (request.form.get("policy_mode") or "").strip().lower()

    target_user = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    target_res = query_one("SELECT * FROM resources WHERE id = ?", (resource_id,))
    if not target_user or not target_res:
        flash("Invalid user or resource selected.", "danger")
        return redirect(url_for("admin.manage_users"))

    if policy_mode == "default":
        execute_db(
            "DELETE FROM user_permissions WHERE user_id = ? AND resource_id = ?",
            (user_id, resource_id),
        )
        desc = "Reverted to role-based default policy"
    elif policy_mode in ("allow", "deny"):
        can_access = 1 if policy_mode == "allow" else 0
        execute_db(
            """
            INSERT INTO user_permissions (user_id, resource_id, can_access, granted_by, updated_at)
            VALUES (?, ?, ?, ?, datetime('now'))
            ON CONFLICT(user_id, resource_id) DO UPDATE SET
                can_access = excluded.can_access,
                granted_by = excluded.granted_by,
                updated_at = datetime('now')
            """,
            (user_id, resource_id, can_access, admin_user["id"]),
        )
        desc = f"Set explicit {policy_mode.upper()} policy"
    else:
        flash("Invalid permission mode.", "danger")
        return redirect(url_for("admin.manage_users"))

    log_security_event(
        user_id=admin_user["id"],
        username=admin_user["username"],
        event_type="ADMIN_POLICY_UPDATE",
        resource_name=target_res["name"],
        status="INFO",
        reason=f"{desc} for user '{target_user['username']}'.",
        ip_address=get_client_ip(),
    )
    flash(
        f"Policy updated: '{target_user['username']}' -> '{target_res['name']}' ({policy_mode.upper()}).",
        "success",
    )
    return redirect(url_for("admin.manage_users"))


@admin_bp.route("/devices")
@admin_required
def manage_devices():
    """Review device posture, assign trust levels, and approve or revoke endpoints."""
    admin_user = get_current_user()
    current_device = get_current_device_for_user(admin_user["id"])
    devices = query_all(
        """
        SELECT d.*, u.username, u.role
        FROM devices d
        JOIN users u ON d.user_id = u.id
        ORDER BY d.is_flagged DESC, d.last_seen DESC, d.id DESC
        """
    )
    return render_template(
        "admin_devices.html",
        user=admin_user,
        current_device=current_device,
        devices=devices,
    )


@admin_bp.route("/devices/<int:device_id>/status", methods=["POST"])
@admin_required
def update_device_status(device_id):
    """Update simulated trust status and trust level of a registered device."""
    require_csrf()
    admin_user = get_current_user()
    new_status = (request.form.get("trust_status") or "").strip().lower()
    new_level = (request.form.get("trust_level") or "").strip().lower()

    if new_status not in ("trusted", "untrusted", "pending_review", "revoked"):
        flash("Invalid device trust status.", "danger")
        return redirect(url_for("admin.manage_devices"))

    if not new_level:
        new_level = "high" if new_status == "trusted" else ("medium" if new_status == "pending_review" else "low")
    if new_level not in ("high", "medium", "low"):
        flash("Invalid trust level.", "danger")
        return redirect(url_for("admin.manage_devices"))

    device = query_one(
        """
        SELECT d.*, u.username
        FROM devices d
        JOIN users u ON d.user_id = u.id
        WHERE d.id = ?
        """,
        (device_id,),
    )
    if not device:
        flash("Device record not found.", "danger")
        return redirect(url_for("admin.manage_devices"))

    is_flagged = 0 if new_status == "trusted" else 1
    execute_db(
        """
        UPDATE devices
        SET trust_status = ?, trust_level = ?, is_flagged = ?, verified_by = ?
        WHERE id = ?
        """,
        (new_status, new_level, is_flagged, admin_user["username"], device_id),
    )
    log_security_event(
        user_id=admin_user["id"],
        username=admin_user["username"],
        event_type="DEVICE_TRUST_UPDATED",
        status="INFO",
        reason=(
            f"Updated device '{device['device_name']}' (Owner: {device['username']}) "
            f"to status '{new_status.upper()}' with trust level '{new_level.upper()}'."
        ),
        ip_address=get_client_ip(),
        device_info=device["device_name"],
    )
    flash(
        f"Device '{device['device_name']}' is now {new_status.upper()} (Trust Level: {new_level.upper()}).",
        "success",
    )
    return redirect(url_for("admin.manage_devices"))


@admin_bp.route("/logs")
@admin_required
def security_logs():
    """Inspect filterable security audit logs and manage active security alerts."""
    admin_user = get_current_user()
    status_filter = (request.args.get("status") or "").strip().upper()
    username_filter = (request.args.get("username") or "").strip()

    sql = "SELECT * FROM security_logs WHERE 1=1"
    params = []
    if status_filter in ("SUCCESS", "FAILED", "GRANTED", "DENIED", "STEP_UP", "INFO"):
        sql += " AND status = ?"
        params.append(status_filter)
    if username_filter:
        sql += " AND username LIKE ?"
        params.append(f"%{username_filter}%")
    sql += " ORDER BY timestamp DESC, id DESC LIMIT 120"

    logs = query_all(sql, tuple(params))
    alerts = query_all(
        """
        SELECT a.*, u.username
        FROM security_alerts a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.is_resolved ASC, a.created_at DESC, a.id DESC
        """
    )

    return render_template(
        "admin_logs.html",
        user=admin_user,
        logs=logs,
        alerts=alerts,
        status_filter=status_filter,
        username_filter=username_filter,
    )


@admin_bp.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
@admin_required
def resolve_alert(alert_id):
    """Mark a security alert as resolved."""
    require_csrf()
    admin_user = get_current_user()
    alert = query_one("SELECT * FROM security_alerts WHERE id = ?", (alert_id,))
    if not alert:
        flash("Alert not found.", "danger")
        return redirect(url_for("admin.security_logs"))

    execute_db(
        """
        UPDATE security_alerts
        SET is_resolved = 1, resolved_at = datetime('now')
        WHERE id = ?
        """,
        (alert_id,),
    )
    log_security_event(
        user_id=admin_user["id"],
        username=admin_user["username"],
        event_type="ALERT_RESOLVED",
        status="INFO",
        reason=f"Resolved alert #{alert_id}: {alert['title']}.",
        ip_address=get_client_ip(),
    )
    flash(f"Security alert #{alert_id} marked as resolved.", "success")
    return redirect(url_for("admin.security_logs"))
