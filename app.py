"""
Main Flask entry point for the Zero Trust Network Access (ZTNA) Gateway.
"""

from flask import Flask, render_template, session

from config import Config
from database.db import close_db, init_db
from database.seed import seed_database
from routes.admin_routes import admin_bp
from routes.auth_routes import auth_bp
from routes.user_routes import user_bp
from security.auth import generate_csrf_token, get_current_user
from security.device_trust import get_current_device_for_user


def create_app(test_config=None):
    """Application factory for creating and configuring the Flask app."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    # Initialize SQLite schema and sample academic demo data
    init_db(app)
    seed_database(app.config["DATABASE_PATH"])

    # Teardown hook for SQLite connection
    app.teardown_appcontext(close_db)

    # Register route blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)

    @app.context_processor
    def inject_security_context():
        """Inject active user, device status, CSRF token, and demo flag into all templates."""
        user = get_current_user()
        device = get_current_device_for_user(user["id"]) if user else None
        return {
            "current_user": user,
            "current_device": device,
            "mfa_verified": bool(session.get("mfa_verified")),
            "csrf_token": generate_csrf_token,
            "demo_mode": app.config.get("DEMO_MODE", False),
        }

    @app.errorhandler(403)
    def forbidden(err):
        user = get_current_user()
        device = get_current_device_for_user(user["id"]) if user else None
        return (
            render_template(
                "access_denied.html",
                user=user,
                current_device=device,
                resource=None,
                decision={
                    "decision": "ACCESS DENIED",
                    "granted": False,
                    "checks": [],
                    "reason": getattr(err, "description", "Access forbidden by Zero Trust Policy."),
                },
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(err):
        user = get_current_user()
        device = get_current_device_for_user(user["id"]) if user else None
        return (
            render_template(
                "access_denied.html",
                user=user,
                current_device=device,
                resource=None,
                decision={
                    "decision": "NOT FOUND (404)",
                    "granted": False,
                    "checks": [],
                    "reason": "The requested gateway endpoint or protected resource was not found.",
                },
            ),
            404,
        )

    @app.errorhandler(500)
    def internal_error(err):
        user = get_current_user()
        return (
            render_template(
                "access_denied.html",
                user=user,
                current_device=None,
                resource=None,
                decision={
                    "decision": "GATEWAY ERROR (500)",
                    "granted": False,
                    "checks": [],
                    "reason": "An unexpected internal gateway error occurred.",
                },
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=not app.config.get("IS_PRODUCTION", False))
