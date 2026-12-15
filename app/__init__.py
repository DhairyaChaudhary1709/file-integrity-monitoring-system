"""
app/__init__.py
---------------
Flask application factory.

The factory pattern lets us create the app with different configs
(e.g. testing vs. production) without module-level side effects.

CLOUD DEMO MODE
---------------
When config.DEMO_MODE is true (see config.py), the factory installs:

  * A session-login gate on every page and API route (except /login,
    /healthz and static assets).
  * CSRF protection for every state-changing request (POST/PUT/PATCH/
    DELETE), comparing an X-CSRF-Token header (or csrf_token field)
    against a per-session token exposed to templates as csrf_token().

Local behaviour (DEMO_MODE off) is completely unchanged.
"""

import secrets

from flask import Flask, session, request, redirect, url_for, jsonify
from flask_sqlalchemy import SQLAlchemy
from config import Config

# Create the SQLAlchemy instance here so models can import it
# without causing circular imports.
db = SQLAlchemy()


def _csrf_token():
    """Return (creating if needed) the CSRF token bound to this session."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def _install_demo_protection(app):
    """Attach demo-mode authentication and CSRF hooks to the app."""

    @app.before_request
    def _demo_auth_and_csrf():
        demo = app.config.get("DEMO_MODE")
        endpoint = request.endpoint or ""

        # Static files and the health check stay public in demo mode.
        if endpoint.startswith("static") or endpoint == "main.healthz":
            return None

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            supplied = (
                request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
            )
            if not supplied and request.is_json:
                body = request.get_json(silent=True) or {}
                supplied = body.get("csrf_token")
            if not supplied or supplied != session.get("csrf_token"):
                return jsonify({
                    "success": False,
                    "message": "Missing or invalid CSRF token.",
                }), 403

        if endpoint == "main.login":
            return None

        if not session.get("demo_authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({
                    "success": False,
                    "message": "Authentication required.",
                }), 401
            return redirect(url_for("main.login"))

        return None

    app.jinja_env.globals["csrf_token"] = _csrf_token

    @app.context_processor
    def _inject_demo_flag():
        return {"demo_mode": app.config.get("DEMO_MODE", False)}


def create_app(config_class=Config):
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Fail securely: if demo mode was requested but credentials are missing,
    # refuse to serve an unauthenticated public instance.
    if app.config.get("DEMO_MODE_REQUESTED") and not app.config.get("DEMO_PASSWORD"):
        raise RuntimeError(
            "FIMS_DEMO_MODE=true requires FIMS_DEMO_PASSWORD (and preferably "
            "FIMS_DEMO_USER) to be set. Refusing to start an unprotected demo."
        )

    # Attach SQLAlchemy to this app instance
    db.init_app(app)

    # Register all routes from routes.py
    from app.routes import main
    app.register_blueprint(main)

    if app.config.get("DEMO_MODE"):
        _install_demo_protection(app)

    return app
