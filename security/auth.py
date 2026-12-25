"""
Authentication, password hashing, input validation, CSRF protection,
MFA OTP lifecycle, and route access decorators.
"""

import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import abort, current_app, flash, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import execute_db, query_one

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_registration_input(username, full_name, email, password, confirm_password):
    """Validate user registration fields and return a list of error strings."""
    errors = []
    if not USERNAME_RE.match(username or ""):
        errors.append(
            "Username must be 3-32 characters and contain only letters, numbers, '.', '_', or '-'."
        )
    if not full_name or len(full_name.strip()) < 2:
        errors.append("Full name must be at least 2 characters.")
    if not EMAIL_RE.match(email or ""):
        errors.append("Please enter a valid email address.")
    if not password or len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    else:
        if not re.search(r"[A-Z]", password):
            errors.append("Password must include at least one uppercase letter.")
        if not re.search(r"[a-z]", password):
            errors.append("Password must include at least one lowercase letter.")
        if not re.search(r"[0-9]", password):
            errors.append("Password must include at least one digit.")
    if password != confirm_password:
        errors.append("Password and confirmation password do not match.")
    return errors


def hash_password(password):
    """Hash a plaintext password using Werkzeug's salted password hashing."""
    return generate_password_hash(password)


def verify_password(password_hash, password):
    """Verify a plaintext password against a stored hash."""
    return check_password_hash(password_hash, password)


def generate_csrf_token():
    """Return a session-bound CSRF token, generating one if absent."""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


def verify_csrf_token(submitted_token):
    """Constant-time validation of submitted CSRF token."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return secrets.compare_digest(str(expected), str(submitted_token))


def require_csrf():
    """Validate CSRF token for POST requests from forms or JSON headers."""
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not verify_csrf_token(token):
        abort(403, description="Invalid or missing CSRF security token.")


def issue_otp(user_id):
    """
    Generate a cryptographically random 6-digit OTP, store its hash in SQLite,
    and invalidate previous unused OTPs for the user.
    Returns (otp_code, expires_at_str).
    """
    # Invalidate older active OTPs for this user
    execute_db(
        "UPDATE otp_codes SET is_used = 1 WHERE user_id = ? AND is_used = 0",
        (user_id,),
    )

    otp_code = f"{secrets.randbelow(1000000):06d}"
    otp_hash = generate_password_hash(otp_code)
    ttl_minutes = current_app.config.get("OTP_EXPIRY_MINUTES", 5)
    expires_dt = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
    expires_str = expires_dt.strftime("%Y-%m-%d %H:%M:%S")

    execute_db(
        """
        INSERT INTO otp_codes (user_id, otp_hash, expires_at, attempts, is_used)
        VALUES (?, ?, ?, 0, 0)
        """,
        (user_id, otp_hash, expires_str),
    )

    if not current_app.config.get("IS_PRODUCTION", False):
        print(
            f"[ZTNA MFA SIMULATOR] Temporary OTP for user_id={user_id}: "
            f"{otp_code} (expires {expires_str} UTC)"
        )

    return otp_code, expires_str


def verify_user_otp(user_id, submitted_otp):
    """
    Validate a submitted 6-digit OTP against the latest unused OTP record.
    Returns (ok: bool, message: str).
    """
    cleaned = (submitted_otp or "").strip()
    if not re.match(r"^\d{6}$", cleaned):
        return False, "OTP must be a valid 6-digit numeric code."

    record = query_one(
        """
        SELECT * FROM otp_codes
        WHERE user_id = ? AND is_used = 0
        ORDER BY id DESC LIMIT 1
        """,
        (user_id,),
    )
    if not record:
        return False, "No active OTP challenge found. Please request a new OTP."

    max_attempts = current_app.config.get("OTP_MAX_ATTEMPTS", 5)
    if record["attempts"] >= max_attempts:
        execute_db("UPDATE otp_codes SET is_used = 1 WHERE id = ?", (record["id"],))
        return False, "Maximum OTP verification attempts exceeded. Please request a new OTP."

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    if now_utc > record["expires_at"]:
        execute_db("UPDATE otp_codes SET is_used = 1 WHERE id = ?", (record["id"],))
        return False, "This OTP has expired. Please generate a new OTP."

    if check_password_hash(record["otp_hash"], cleaned):
        execute_db("UPDATE otp_codes SET is_used = 1 WHERE id = ?", (record["id"],))
        return True, "Multi-Factor Authentication verified."

    execute_db(
        "UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?",
        (record["id"],),
    )
    remaining = max(0, max_attempts - (record["attempts"] + 1))
    return False, f"Invalid OTP code. {remaining} attempt(s) remaining."


def get_current_user():
    """Return the active user row from session, verifying active session status."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user or not user["is_active"]:
        return None

    session_token = session.get("session_token")
    if session_token:
        active_row = query_one(
            """
            SELECT is_active FROM active_sessions
            WHERE session_token = ? AND user_id = ?
            """,
            (session_token, user_id),
        )
        if not active_row or active_row["is_active"] != 1:
            session.clear()
            return None

    return user


def login_required(view):
    """Ensure the request has a valid authenticated user session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            session.clear()
            flash("Please log in to access the Zero Trust Gateway.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def mfa_required(view):
    """Ensure the authenticated user has completed the MFA OTP challenge."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            session.clear()
            flash("Please log in first.", "warning")
            return redirect(url_for("auth.login"))
        if not session.get("mfa_verified"):
            flash("Multi-Factor Authentication (OTP) verification is required.", "warning")
            return redirect(url_for("auth.mfa_verify"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Restrict access strictly to users with the 'admin' role after MFA."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            session.clear()
            flash("Please log in first.", "warning")
            return redirect(url_for("auth.login"))
        if not session.get("mfa_verified"):
            flash("Multi-Factor Authentication (OTP) verification is required.", "warning")
            return redirect(url_for("auth.mfa_verify"))
        if user["role"] != "admin":
            abort(403, description="Zero Trust Policy Violation: Administrator role required.")
        return view(*args, **kwargs)

    return wrapped
