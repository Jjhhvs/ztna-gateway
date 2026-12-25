"""
Simulated Device-Trust & Endpoint Posture Module.

NOTE FOR ACADEMIC EVALUATION:
In enterprise production ZTNA deployments, device trust relies on cryptographic
client certificates (mTLS), MDM/EDR health telemetry, and TPM hardware attestation.
For this B.Sc. Cyber Security academic project, device verification is explicitly
implemented as a SIMULATED browser/OS posture check stored in SQLite.
"""

import hashlib
from flask import request, session
from database.db import execute_db, query_one


def parse_user_agent(ua_string):
    """Extract readable browser and OS names from an HTTP User-Agent string."""
    ua = ua_string or ""

    if "Edg/" in ua or "Edge/" in ua:
        browser = "Microsoft Edge"
    elif "OPR/" in ua or "Opera" in ua:
        browser = "Opera"
    elif "Firefox/" in ua:
        browser = "Mozilla Firefox"
    elif "Chrome/" in ua and "Chromium" not in ua:
        browser = "Google Chrome"
    elif "Safari/" in ua and "Chrome/" not in ua:
        browser = "Apple Safari"
    elif "curl/" in ua.lower():
        browser = "CLI / cURL"
    else:
        browser = "Unknown Browser"

    if "Windows NT 10.0" in ua or "Windows NT 11.0" in ua:
        os_name = "Windows 10/11"
    elif "Windows" in ua:
        os_name = "Windows"
    elif "Android" in ua:
        os_name = "Android"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS / iPadOS"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Unknown OS"

    return browser, os_name


def compute_device_fingerprint(user_agent, platform_hint="Unknown", screen_hint="Unknown"):
    """Compute a deterministic SHA-256 fingerprint for the current browser/device."""
    raw = f"{user_agent}|{platform_hint}|{screen_hint}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def register_or_update_current_device(user_id, ip_address, platform_hint=None, screen_hint=None):
    """
    Identify the client's device using User-Agent + optional JS posture hints,
    register new unknown devices as flagged 'untrusted' (low trust level),
    or update last_seen if already known.
    Returns (device_row, is_new_device).
    """
    ua = request.headers.get("User-Agent", "Unknown")
    p_hint = (platform_hint or session.get("device_platform_hint") or "WebClient")[:40]
    s_hint = (screen_hint or session.get("device_screen_hint") or "Standard")[:40]

    session["device_platform_hint"] = p_hint
    session["device_screen_hint"] = s_hint

    fingerprint = compute_device_fingerprint(ua, p_hint, s_hint)
    browser, os_name = parse_user_agent(ua)
    device_name = f"{browser} on {os_name}"

    existing = query_one(
        """
        SELECT * FROM devices
        WHERE user_id = ? AND device_fingerprint = ?
        """,
        (user_id, fingerprint),
    )

    if existing:
        execute_db(
            """
            UPDATE devices
            SET ip_address = ?, last_seen = datetime('now')
            WHERE id = ?
            """,
            (ip_address, existing["id"]),
        )
        session["current_device_id"] = existing["id"]
        return query_one("SELECT * FROM devices WHERE id = ?", (existing["id"],)), False

    new_id = execute_db(
        """
        INSERT INTO devices (
            user_id, device_fingerprint, device_name, browser, os_name,
            platform_hint, ip_address, trust_level, trust_status, is_flagged
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'low', 'untrusted', 1)
        """,
        (user_id, fingerprint, device_name, browser, os_name, p_hint, ip_address),
    )
    session["current_device_id"] = new_id
    return query_one("SELECT * FROM devices WHERE id = ?", (new_id,)), True


def get_current_device_for_user(user_id):
    """Fetch the device bound to the current session/browser for this user."""
    device_id = session.get("current_device_id")
    if device_id:
        row = query_one(
            "SELECT * FROM devices WHERE id = ? AND user_id = ?",
            (device_id, user_id),
        )
        if row:
            return row

    ua = request.headers.get("User-Agent", "Unknown")
    p_hint = session.get("device_platform_hint", "WebClient")
    s_hint = session.get("device_screen_hint", "Standard")
    fp = compute_device_fingerprint(ua, p_hint, s_hint)
    return query_one(
        "SELECT * FROM devices WHERE user_id = ? AND device_fingerprint = ?",
        (user_id, fp),
    )
