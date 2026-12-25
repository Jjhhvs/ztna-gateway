"""
User Portal & Protected Resource Center Routes for SECUREGATE.
Every resource access request passes through the Zero Trust Policy Engine.
"""

import json
from flask import Blueprint, abort, flash, redirect, render_template, session, url_for

from database.db import execute_db, query_all, query_one
from security.auth import get_current_user, mfa_required, require_csrf
from security.device_trust import get_current_device_for_user
from security.logger import create_security_alert, get_client_ip, log_security_event
from security.ztna_engine import (
    DECISION_GRANTED,
    DECISION_STEP_UP,
    evaluate_zero_trust_access,
)

user_bp = Blueprint("user", __name__)


def _touch_session():
    token = session.get("session_token")
    if token:
        execute_db(
            "UPDATE active_sessions SET last_activity = datetime('now') WHERE session_token = ?",
            (token,),
        )


@user_bp.route("/dashboard")
@mfa_required
def dashboard():
    """User Portal: profile, auth status, device verification status, and protected resources."""
    _touch_session()
    user = get_current_user()
    current_device = get_current_device_for_user(user["id"])
    user_devices = query_all(
        "SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen DESC",
        (user["id"],),
    )
    resources = query_all("SELECT * FROM resources ORDER BY id ASC")

    resource_cards = []
    for res in resources:
        decision = evaluate_zero_trust_access(user, current_device, res)
        resource_cards.append({"resource": res, "decision": decision})

    recent_logs = query_all(
        """
        SELECT * FROM security_logs
        WHERE user_id = ?
        ORDER BY timestamp DESC, id DESC
        LIMIT 8
        """,
        (user["id"],),
    )

    return render_template(
        "user_dashboard.html",
        user=user,
        current_device=current_device,
        user_devices=user_devices,
        resource_cards=resource_cards,
        recent_logs=recent_logs,
        focus_section="overview",
    )


@user_bp.route("/devices")
@mfa_required
def my_devices():
    """Display the user's registered devices and simulated posture telemetry."""
    _touch_session()
    user = get_current_user()
    current_device = get_current_device_for_user(user["id"])
    devices = query_all(
        "SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen DESC",
        (user["id"],),
    )
    return render_template(
        "user_dashboard.html",
        user=user,
        current_device=current_device,
        user_devices=devices,
        resource_cards=[],
        recent_logs=[],
        focus_section="devices",
    )


@user_bp.route("/devices/request-verification", methods=["POST"])
@mfa_required
def request_device_verification():
    """Flag the current untrusted device as pending administrator verification."""
    require_csrf()
    user = get_current_user()
    current_device = get_current_device_for_user(user["id"])
    if not current_device:
        flash("No active device found in this session.", "danger")
        return redirect(url_for("user.my_devices"))

    if current_device["trust_status"] == "trusted":
        flash("Your current device is already trusted.", "info")
        return redirect(url_for("user.my_devices"))

    if current_device["trust_status"] == "revoked":
        flash("This device has been revoked by an administrator and cannot request verification.", "danger")
        return redirect(url_for("user.my_devices"))

    execute_db(
        """
        UPDATE devices
        SET trust_status = 'pending_review', is_flagged = 1
        WHERE id = ? AND user_id = ?
        """,
        (current_device["id"], user["id"]),
    )
    ip = get_client_ip()
    log_security_event(
        user_id=user["id"],
        username=user["username"],
        event_type="DEVICE_VERIFICATION_REQUESTED",
        status="INFO",
        ip_address=ip,
        device_info=current_device["device_name"],
        reason=f"User requested administrator device-trust approval for '{current_device['device_name']}'.",
    )
    create_security_alert(
        severity="LOW",
        title="Device Verification Requested",
        description=f"User '{user['username']}' submitted '{current_device['device_name']}' for trust review.",
        user_id=user["id"],
        ip_address=ip,
    )
    flash("Device submitted for administrator trust review.", "success")
    return redirect(url_for("user.my_devices"))


@user_bp.route("/resource/<slug>")
@mfa_required
def access_resource(slug):
    """
    Zero Trust Policy Enforcement Point (PEP) for protected resources.
    Returns ACCESS GRANTED, ADDITIONAL VERIFICATION REQUIRED, or ACCESS DENIED.
    """
    _touch_session()
    user = get_current_user()
    current_device = get_current_device_for_user(user["id"])
    resource = query_one("SELECT * FROM resources WHERE slug = ?", (slug,))
    if not resource:
        abort(404, description="Protected resource not found.")

    eval_result = evaluate_zero_trust_access(user, current_device, resource)
    ip = get_client_ip()
    device_label = current_device["device_name"] if current_device else "Unknown Device"

    if eval_result["decision"] == DECISION_GRANTED:
        log_security_event(
            user_id=user["id"],
            username=user["username"],
            event_type="POLICY_EVALUATION",
            resource_name=resource["name"],
            ip_address=ip,
            device_info=device_label,
            status="GRANTED",
            reason=f"ACCESS GRANTED: {eval_result['reason']}",
        )
        try:
            payload_pretty = json.dumps(json.loads(resource["sample_payload"]), indent=2)
        except Exception:
            payload_pretty = resource["sample_payload"]

        return render_template(
            "resource_viewer.html",
            user=user,
            current_device=current_device,
            resource=resource,
            decision=eval_result,
            payload_pretty=payload_pretty,
        )

    is_step_up = eval_result["decision"] == DECISION_STEP_UP
    log_status = "STEP_UP" if is_step_up else "DENIED"

    log_security_event(
        user_id=user["id"],
        username=user["username"],
        event_type="POLICY_EVALUATION",
        resource_name=resource["name"],
        ip_address=ip,
        device_info=device_label,
        status=log_status,
        reason=f"{eval_result['decision']}: {eval_result['reason']}",
    )

    severity = (
        "HIGH"
        if is_step_up
        else ("CRITICAL" if resource["sensitivity_level"] in ("High", "Critical") else "MEDIUM")
    )
    create_security_alert(
        severity=severity,
        title=f"{eval_result['decision']} - {resource['name']}",
        description=(
            f"User '{user['username']}' ({user['role']}) on '{device_label}' ({ip}): "
            f"{eval_result['reason']}"
        ),
        user_id=user["id"],
        ip_address=ip,
    )

    return (
        render_template(
            "access_denied.html",
            user=user,
            current_device=current_device,
            resource=resource,
            decision=eval_result,
        ),
        403,
    )
