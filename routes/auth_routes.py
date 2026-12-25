"""
Authentication & Multi-Factor Authentication (MFA) routes for SECUREGATE.
Handles registration, login, session tracking, temporary OTP challenge, and logout.
"""

import secrets
import sqlite3
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from database.db import execute_db, query_one
from security.auth import (
    get_current_user,
    hash_password,
    issue_otp,
    login_required,
    require_csrf,
    validate_registration_input,
    verify_password,
    verify_user_otp,
)
from security.device_trust import register_or_update_current_device
from security.logger import (
    check_failed_login_threshold,
    create_security_alert,
    get_client_ip,
    log_security_event,
)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def index():
    """Route visitors based on authentication and MFA state."""
    user = get_current_user()
    if not user:
        return redirect(url_for("auth.login"))
    if not session.get("mfa_verified"):
        return redirect(url_for("auth.mfa_verify"))
    if user["role"] == "admin":
        return redirect(url_for("admin.dashboard"))
    return redirect(url_for("user.dashboard"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new standard user account with salted password hashing."""
    if get_current_user() and session.get("mfa_verified"):
        return redirect(url_for("auth.index"))

    if request.method == "POST":
        require_csrf()
        username = (request.form.get("username") or "").strip()
        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        errors = validate_registration_input(
            username, full_name, email, password, confirm_password
        )
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "register.html",
                form_data={"username": username, "full_name": full_name, "email": email},
            )

        existing = query_one(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
        )
        if existing:
            flash("An account with that username or email already exists.", "danger")
            return render_template(
                "register.html",
                form_data={"username": username, "full_name": full_name, "email": email},
            )

        try:
            user_id = execute_db(
                """
                INSERT INTO users (username, full_name, email, password_hash, role, is_active)
                VALUES (?, ?, ?, ?, 'employee', 1)
                """,
                (username, full_name, email, hash_password(password)),
            )
        except sqlite3.IntegrityError:
            flash("Could not create account due to duplicate username or email.", "danger")
            return render_template("register.html", form_data={"username": username, "full_name": full_name, "email": email})

        ip = get_client_ip()
        platform_hint = request.form.get("platform_hint")
        screen_hint = request.form.get("screen_hint")
        register_or_update_current_device(user_id, ip, platform_hint, screen_hint)

        log_security_event(
            user_id=user_id,
            username=username,
            event_type="USER_REGISTERED",
            status="SUCCESS",
            reason="New user account registered; device flagged untrusted pending verification.",
            ip_address=ip,
        )
        flash(
            "Registration successful! Please sign in and verify your MFA OTP.",
            "success",
        )
        return redirect(url_for("auth.login"))

    return render_template("register.html", form_data={})


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Verify credentials, fingerprint device posture, create tracked session, and issue OTP."""
    if get_current_user() and session.get("mfa_verified"):
        return redirect(url_for("auth.index"))

    if request.method == "POST":
        require_csrf()
        identifier = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        platform_hint = request.form.get("platform_hint")
        screen_hint = request.form.get("screen_hint")
        ip = get_client_ip()

        if not identifier or not password:
            flash("Please enter both username/email and password.", "danger")
            return render_template("login.html")

        user = query_one(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
        )

        if not user or not verify_password(user["password_hash"], password):
            log_security_event(
                user_id=user["id"] if user else None,
                username=identifier,
                event_type="LOGIN_FAILED",
                status="FAILED",
                reason="Invalid username or password.",
                ip_address=ip,
            )
            check_failed_login_threshold(
                user["id"] if user else None, identifier, ip
            )
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        if user["is_active"] != 1:
            log_security_event(
                user_id=user["id"],
                username=user["username"],
                event_type="LOGIN_FAILED",
                status="FAILED",
                reason="Attempted login to a deactivated account.",
                ip_address=ip,
            )
            flash("This account has been deactivated by an administrator.", "danger")
            return render_template("login.html")

        # Reset session state while preserving CSRF
        csrf_token = session.get("_csrf_token")
        session.clear()
        if csrf_token:
            session["_csrf_token"] = csrf_token
        session.permanent = True
        session["user_id"] = user["id"]
        session["mfa_verified"] = False

        # Identify & flag unknown devices (Simulated Device Posture Check)
        device, is_new_device = register_or_update_current_device(
            user["id"], ip, platform_hint, screen_hint
        )
        if is_new_device:
            create_security_alert(
                severity="MEDIUM",
                title="Unknown Device Detected & Flagged",
                description=(
                    f"New unrecognized device '{device['device_name']}' logged in for "
                    f"user '{user['username']}' from IP {ip}. Marked untrusted."
                ),
                user_id=user["id"],
                ip_address=ip,
            )

        # Create real-time tracked session row in SQLite
        session_token = secrets.token_hex(16)
        session["session_token"] = session_token
        execute_db(
            """
            INSERT INTO active_sessions (session_token, user_id, device_id, ip_address, mfa_verified, is_active)
            VALUES (?, ?, ?, ?, 0, 1)
            """,
            (session_token, user["id"], device["id"], ip),
        )

        # Issue temporary 6-digit OTP
        otp_code, _ = issue_otp(user["id"])
        if current_app.config.get("DEMO_MODE", False):
            session["demo_otp_preview"] = otp_code

        log_security_event(
            user_id=user["id"],
            username=user["username"],
            event_type="LOGIN_SUCCESS",
            status="SUCCESS",
            reason=(
                f"Password verified on '{device['device_name']}' "
                f"(status: {device['trust_status']}). MFA OTP issued."
            ),
            ip_address=ip,
            device_info=device["device_name"],
        )
        flash("Credentials verified. Complete the 6-digit MFA challenge.", "info")
        return redirect(url_for("auth.mfa_verify"))

    return render_template("login.html")


@auth_bp.route("/mfa-verify", methods=["GET", "POST"])
@login_required
def mfa_verify():
    """Verify the temporary 6-digit OTP challenge."""
    user = get_current_user()
    if session.get("mfa_verified"):
        return redirect(url_for("auth.index"))

    if request.method == "POST":
        require_csrf()
        submitted_otp = request.form.get("otp_code") or ""
        ip = get_client_ip()
        ok, msg = verify_user_otp(user["id"], submitted_otp)

        if ok:
            session["mfa_verified"] = True
            session.pop("demo_otp_preview", None)
            if session.get("session_token"):
                execute_db(
                    """
                    UPDATE active_sessions
                    SET mfa_verified = 1, last_activity = datetime('now')
                    WHERE session_token = ?
                    """,
                    (session["session_token"],),
                )
            log_security_event(
                user_id=user["id"],
                username=user["username"],
                event_type="MFA_VERIFIED",
                status="SUCCESS",
                reason="6-digit temporary OTP verified successfully.",
                ip_address=ip,
            )
            flash("MFA verified. Welcome to SECUREGATE Zero Trust Gateway.", "success")
            if user["role"] == "admin":
                return redirect(url_for("admin.dashboard"))
            return redirect(url_for("user.dashboard"))

        log_security_event(
            user_id=user["id"],
            username=user["username"],
            event_type="MFA_FAILED",
            status="FAILED",
            reason=msg,
            ip_address=ip,
        )
        check_failed_login_threshold(user["id"], user["username"], ip)
        flash(msg, "danger")

    demo_otp = (
        session.get("demo_otp_preview")
        if current_app.config.get("DEMO_MODE", False)
        else None
    )
    return render_template("mfa_verify.html", user=user, demo_otp=demo_otp)


@auth_bp.route("/mfa-resend", methods=["POST"])
@login_required
def mfa_resend():
    """Issue a fresh temporary OTP for the current user."""
    require_csrf()
    user = get_current_user()
    if session.get("mfa_verified"):
        return redirect(url_for("auth.index"))

    otp_code, _ = issue_otp(user["id"])
    if current_app.config.get("DEMO_MODE", False):
        session["demo_otp_preview"] = otp_code

    log_security_event(
        user_id=user["id"],
        username=user["username"],
        event_type="MFA_OTP_REISSUED",
        status="INFO",
        reason="User requested a new temporary 6-digit OTP.",
        ip_address=get_client_ip(),
    )
    flash("A new 6-digit temporary OTP has been generated.", "info")
    return redirect(url_for("auth.mfa_verify"))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Terminate the user's session securely and close active session record."""
    require_csrf()
    user = get_current_user()
    token = session.get("session_token")
    if token:
        execute_db(
            "UPDATE active_sessions SET is_active = 0 WHERE session_token = ?",
            (token,),
        )
    if user:
        log_security_event(
            user_id=user["id"],
            username=user["username"],
            event_type="LOGOUT",
            status="INFO",
            reason="User logged out and active session terminated.",
            ip_address=get_client_ip(),
        )
    session.clear()
    flash("You have been securely logged out.", "info")
    return redirect(url_for("auth.login"))
