"""
tests/conftest.py
-----------------
Shared pytest fixtures for the FIMS integration, security and scheduler
test suites.

DESIGN DECISIONS
----------------
1.  Every test that touches the database uses an in-memory SQLite database
    (sqlite:///:memory:).  This means:
      - Each test function gets a brand-new, empty database.
      - The real fims.db file on disk is NEVER read or written during tests.
      - Tests are fast and fully isolated from each other.

2.  MONITOR_ROOT is set to an isolated temporary directory created fresh for
    each test by the `monitor_root` fixture.  This means:
      - Tests cannot accidentally register real OS files or project files.
      - The authorisation check in validate_path() is exercised correctly.
      - Security tests for path traversal use temp files outside this root,
        not real OS system files, so test results are OS-independent.

3.  The background APScheduler is NEVER started during ordinary tests.
    Tests that need scanning call `scan_all_files(app)` directly.
    A dedicated scheduler integration test (TestSchedulerIntegration) starts
    the real scheduler with a 1-second interval and shuts it down cleanly.

4.  The Flask test client is used for all HTTP tests.  Flask sets
    TESTING=True which makes the app raise exceptions instead of returning
    500 responses, giving clearer failure messages.

FIXTURES PROVIDED
-----------------
monitor_root   — Isolated tmp directory used as MONITOR_ROOT for each test.
app            — Flask app with TESTING=True, in-memory DB, isolated MONITOR_ROOT.
db_session     — SQLAlchemy session bound to the in-memory DB.
client         — Flask test client bound to the app fixture.
authorized_file — A real temporary file inside monitor_root with known content.
"""

import os
import pytest


# ---------------------------------------------------------------------------
# monitor_root fixture — isolated authorized directory per test
# ---------------------------------------------------------------------------
@pytest.fixture()
def monitor_root(tmp_path):
    """
    Create an isolated temporary directory to serve as MONITOR_ROOT.

    Using a fresh tmp_path subdirectory per test ensures:
      - No test can accidentally monitor project files or OS files.
      - Path traversal tests that escape this directory are genuinely
        unauthorised, regardless of what OS files exist on the machine.
      - Tests are fully independent of each other.

    Returns:
        pathlib.Path: Resolved absolute path to the isolated root.
    """
    root = tmp_path / "authorized_monitor_root"
    root.mkdir()
    return root.resolve()


# ---------------------------------------------------------------------------
# TestConfig — built dynamically via a factory so MONITOR_ROOT is injected
# ---------------------------------------------------------------------------
def make_test_config(monitor_root_path):
    """
    Build a test configuration class with the given MONITOR_ROOT.

    We build a fresh class per call so each test fixture gets its own
    config object pointing at its own isolated directory.

    Args:
        monitor_root_path (pathlib.Path | str): The isolated temp directory.

    Returns:
        A class (not an instance) suitable for Flask's config.from_object().
    """

    class TestConfig:
        TESTING                        = True
        SECRET_KEY                     = "test-secret-key-not-for-production"
        # In-memory SQLite: each test starts with a completely fresh database.
        SQLALCHEMY_DATABASE_URI        = "sqlite:///:memory:"
        SQLALCHEMY_TRACK_MODIFICATIONS = False
        SCAN_INTERVAL_SECONDS          = 30
        DEBUG                          = False
        # Point MONITOR_ROOT at the isolated directory for this test.
        MONITOR_ROOT                   = str(monitor_root_path)

    return TestConfig


# ---------------------------------------------------------------------------
# app fixture — one isolated Flask application per test function
# ---------------------------------------------------------------------------
@pytest.fixture()
def app(monitor_root):
    """
    Create a Flask application fully configured for testing.

    - Uses sqlite:///:memory: so no real database file is created.
    - Sets MONITOR_ROOT to an isolated per-test temporary directory.
    - Database tables are created before the test and dropped after.

    Scope is 'function' (default) so every test gets a completely clean
    application with its own in-memory database and its own MONITOR_ROOT.
    """
    from app import create_app, db as _db

    config_class = make_test_config(monitor_root)
    flask_app = create_app(config_class=config_class)

    with flask_app.app_context():
        _db.create_all()
        yield flask_app
        _db.session.remove()
        _db.drop_all()


# ---------------------------------------------------------------------------
# db_session fixture
# ---------------------------------------------------------------------------
@pytest.fixture()
def db_session(app):
    """Direct access to the SQLAlchemy session for the current test app."""
    from app import db
    yield db.session


# ---------------------------------------------------------------------------
# client fixture
# ---------------------------------------------------------------------------
@pytest.fixture()
def client(app):
    """Flask test client for HTTP-level tests."""
    return app.test_client()


# ---------------------------------------------------------------------------
# authorized_file fixture — a real file inside monitor_root
# ---------------------------------------------------------------------------
@pytest.fixture()
def authorized_file(monitor_root):
    """
    Create a temporary text file with known content inside monitor_root.

    All integration tests that need to register a file use this fixture
    instead of tmp_path directly.  This guarantees the file is inside the
    authorized monitoring directory and validate_path() will accept it.

    Returns:
        pathlib.Path: Path to the file (inside monitor_root).
    """
    f = monitor_root / "test_sample.txt"
    f.write_text("FIMS test content — original", encoding="utf-8")
    return f


# ---------------------------------------------------------------------------
# Backward-compatible alias: existing tests use `sample_file`
# ---------------------------------------------------------------------------
@pytest.fixture()
def sample_file(authorized_file):
    """
    Alias for authorized_file, used by existing tests.

    All existing tests that used `sample_file` now automatically receive
    a file inside the per-test MONITOR_ROOT, so the security validation
    passes without changing any test code.
    """
    return authorized_file


# ---------------------------------------------------------------------------
# Convenience helpers — imported by test files
# ---------------------------------------------------------------------------
def add_file_via_api(client, filepath):
    """POST to /api/add-file and return the response object."""
    import json
    return client.post(
        "/api/add-file",
        data=json.dumps({"filepath": str(filepath)}),
        content_type="application/json",
    )


def get_status(client):
    """GET /api/status and return the parsed JSON list."""
    return client.get("/api/status").get_json()


def scan_now(client):
    """POST /api/scan-now and return the parsed JSON dict."""
    return client.post("/api/scan-now").get_json()


def get_logs(client):
    """GET /api/logs and return the parsed JSON list."""
    return client.get("/api/logs").get_json()


def get_alerts(client, **params):
    """GET /api/alerts with optional query params and return JSON list."""
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    url = "/api/alerts" + (f"?{qs}" if qs else "")
    return client.get(url).get_json()


def get_unread_count(client):
    """GET /api/alerts/unread-count and return the integer count."""
    return client.get("/api/alerts/unread-count").get_json().get("unread", 0)
