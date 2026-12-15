"""
config.py
---------
Central configuration for the FIMS application.
Change values here to adjust behaviour without touching other files.

Environment variables (set in a .env file or your shell):
  SECRET_KEY            - Flask session signing key. REQUIRED in production.
  FIMS_SCAN_INTERVAL    - Auto-scan interval in seconds. Default: 30.
  FIMS_DEBUG            - Set to "true" to enable Flask debug mode. Default: false.

Copy .env.example to .env and fill in your values before running the app.
"""

import os
import secrets

# Base directory of this file (project root)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# ---------------------------------------------------------------------------
# Load a .env file if python-dotenv is available (optional dev dependency).
# This keeps secrets out of the codebase without making dotenv mandatory.
# ---------------------------------------------------------------------------
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(BASE_DIR, ".env"))
except ImportError:
    pass  # dotenv not installed — environment variables must be set another way


# ---------------------------------------------------------------------------
# Cloud demo mode (Render deployment)
# ---------------------------------------------------------------------------
# Enabled only when BOTH are true:
#   * FIMS_DEMO_MODE is "true"/"1"/"yes"
#   * FIMS_DEMO_PASSWORD is set (authentication is mandatory in demo mode)
#
# Demo mode:
#   * Requires session login for every page and API route.
#   * Enforces CSRF tokens on all state-changing requests.
#   * Pins MONITOR_ROOT to the bundled monitored_files/ samples, ignoring any
#     FIMS_MONITOR_ROOT override, so no arbitrary filesystem path is reachable.
#   * Forces DEBUG off and marks session cookies HTTPS-only.
_DEMO_REQUESTED = os.environ.get("FIMS_DEMO_MODE", "").strip().lower() in ("1", "true", "yes")
_DEMO_PASSWORD = os.environ.get("FIMS_DEMO_PASSWORD", "")

DEMO_MODE = _DEMO_REQUESTED and bool(_DEMO_PASSWORD)
DEMO_MODE_REQUESTED = _DEMO_REQUESTED
DEMO_USER = os.environ.get("FIMS_DEMO_USER", "demo")
DEMO_PASSWORD = _DEMO_PASSWORD


class Config:
    # --- Cloud demo mode flags (see block above) ---
    DEMO_MODE = DEMO_MODE
    DEMO_MODE_REQUESTED = DEMO_MODE_REQUESTED
    DEMO_USER = DEMO_USER
    DEMO_PASSWORD = DEMO_PASSWORD
    # --- Security ---
    # Read from environment; fall back to a one-time random key (dev only).
    # In production always set SECRET_KEY explicitly in your .env file.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # --- Authorized monitoring root ---
    # Only files inside this directory (or its subdirectories) may be monitored.
    # This prevents directory traversal attacks and monitoring of OS system files.
    # Override with FIMS_MONITOR_ROOT env var to point at a different directory.
    # The path is resolved to its canonical absolute form at startup.
    # In demo mode the root is PINNED to the bundled monitored_files/ samples
    # and any env override is ignored, so the public instance can only ever
    # touch the sample files shipped with the repository.
    MONITOR_ROOT = os.path.realpath(
        os.path.join(BASE_DIR, "monitored_files")
        if DEMO_MODE
        else (
            os.environ.get("FIMS_MONITOR_ROOT")
            or os.path.join(BASE_DIR, "monitored_files")
        )
    )

    # --- Database ---
    # SQLite file is stored inside the app/database/ folder.
    # Override with DATABASE_URL env var to point at a different database.
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
        "sqlite:///" + os.path.join(BASE_DIR, "app", "database", "fims.db")
    )
    # Disable SQLAlchemy change-tracking overhead (we don't need it)
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Scheduler ---
    # How often (in seconds) the background scanner runs automatically.
    SCAN_INTERVAL_SECONDS = int(os.environ.get("FIMS_SCAN_INTERVAL", 30))

    # --- Flask ---
    # Set FIMS_DEBUG=true in .env to enable detailed error pages during development.
    DEBUG = False if DEMO_MODE else (
        os.environ.get("FIMS_DEBUG", "false").lower() == "true"
    )
    # Only send session cookies over HTTPS on the public cloud instance.
    SESSION_COOKIE_SECURE = DEMO_MODE
