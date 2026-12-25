"""
Configuration module for the Zero Trust Network Access (ZTNA) Gateway.
Separates development/academic demonstration settings from production defaults.
"""

import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "database", "ztna_gateway.db")


class Config:
    """Application and security configuration."""

    # Environment flag: set ZTNA_ENV=production in live deployments
    ZTNA_ENV = os.environ.get("ZTNA_ENV", "development").lower()
    IS_PRODUCTION = ZTNA_ENV == "production"

    # Cryptographic secret key for signing Flask sessions and CSRF tokens
    SECRET_KEY = os.environ.get("ZTNA_SECRET_KEY") or secrets.token_hex(32)

    # SQLite database path
    DATABASE_PATH = os.environ.get("ZTNA_DB_PATH", DATABASE_PATH)

    # Session security settings
    SESSION_COOKIE_NAME = "ztna_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Multi-Factor Authentication (OTP) settings
    OTP_EXPIRY_MINUTES = 5
    OTP_MAX_ATTEMPTS = 5

    # Academic Demo Mode: allows simulated out-of-band OTP display ONLY outside production.
    # In production (ZTNA_ENV=production), OTPs are NEVER returned to the browser.
    DEMO_MODE = (not IS_PRODUCTION) and (
        os.environ.get("ZTNA_DEMO_MODE", "true").lower() == "true"
    )

    # Security alert thresholds
    FAILED_LOGIN_ALERT_THRESHOLD = 3
