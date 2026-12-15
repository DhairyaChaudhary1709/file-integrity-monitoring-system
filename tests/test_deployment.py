"""
tests/test_deployment.py
------------------------
Tests for the cloud demo mode used on the Render deployment.

Covers:
  * Unauthenticated pages redirect to /login; APIs return 401.
  * /healthz stays public.
  * Login rejects bad credentials and accepts correct ones.
  * State-changing requests require a CSRF token (403 without, 200 with).
  * The bundled sample files can be monitored, and paths outside the pinned
    demo MONITOR_ROOT are rejected.
  * The config API never leaks the absolute server filesystem path.
"""

import json

from tests.conftest import make_test_config


def _demo_app(monitor_root):
    from app import create_app, db as _db

    cfg = make_test_config(monitor_root)
    cfg.DEMO_MODE = True
    cfg.DEMO_USER = "demo"
    cfg.DEMO_PASSWORD = "demo-pass"
    cfg.SESSION_COOKIE_SECURE = False  # test client speaks plain HTTP
    flask_app = create_app(config_class=cfg)

    with flask_app.app_context():
        _db.create_all()
        yield flask_app
        _db.session.remove()
        _db.drop_all()


class TestDemoAuth:
    def test_dashboard_requires_login(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            resp = app.test_client().get("/dashboard")
            assert resp.status_code == 302
            assert "/login" in resp.headers["Location"]
        finally:
            list(gen)

    def test_api_requires_auth(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            resp = app.test_client().get("/api/status")
            assert resp.status_code == 401
        finally:
            list(gen)

    def test_healthz_public(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            resp = app.test_client().get("/healthz")
            assert resp.status_code == 200
            assert resp.get_json() == {"status": "ok"}
        finally:
            list(gen)

    def test_login_rejects_bad_credentials(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
            resp = client.post(
                "/login",
                data={"csrf_token": "tok", "username": "demo", "password": "wrong"},
            )
            assert resp.status_code == 401
        finally:
            list(gen)

    def test_login_then_dashboard_and_logout(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
            resp = client.post(
                "/login",
                data={"csrf_token": "tok", "username": "demo", "password": "demo-pass"},
            )
            assert resp.status_code == 302
            assert client.get("/dashboard").status_code == 200
            # /login clears the session; the next page render issues a fresh
            # CSRF token, which the real UI picks up from the meta tag.
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok2"
            assert client.post("/logout", headers={"X-CSRF-Token": "tok2"}).status_code == 302
            assert client.get("/api/status").status_code == 401
        finally:
            list(gen)


class TestDemoCsrf:
    def test_scan_now_rejected_without_token(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
                sess["demo_authenticated"] = True
            assert client.post("/api/scan-now").status_code == 403
        finally:
            list(gen)

    def test_scan_now_accepted_with_token(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
                sess["demo_authenticated"] = True
            resp = client.post("/api/scan-now", headers={"X-CSRF-Token": "tok"})
            assert resp.status_code == 200
        finally:
            list(gen)


class TestDemoRestrictions:
    def test_demo_mode_refuses_to_start_without_password(self, monitor_root):
        """FIMS_DEMO_MODE=true without FIMS_DEMO_PASSWORD must fail securely."""
        import pytest
        from app import create_app
        from tests.conftest import make_test_config

        cfg = make_test_config(monitor_root)
        cfg.DEMO_MODE = False
        cfg.DEMO_MODE_REQUESTED = True
        cfg.DEMO_PASSWORD = None
        with pytest.raises(RuntimeError):
            create_app(config_class=cfg)

    def test_add_file_inside_root_works(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            sample = monitor_root / "sample.txt"
            sample.write_text("demo content", encoding="utf-8")
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
                sess["demo_authenticated"] = True
            resp = client.post(
                "/api/add-file",
                data=json.dumps({"filepath": str(sample)}),
                content_type="application/json",
                headers={"X-CSRF-Token": "tok"},
            )
            assert resp.status_code == 200
            assert resp.get_json()["success"] is True
        finally:
            list(gen)

    def test_add_file_outside_root_rejected(self, monitor_root, tmp_path):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            outside = tmp_path / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
                sess["demo_authenticated"] = True
            resp = client.post(
                "/api/add-file",
                data=json.dumps({"filepath": str(outside)}),
                content_type="application/json",
                headers={"X-CSRF-Token": "tok"},
            )
            assert resp.status_code == 400
            assert resp.get_json()["success"] is False
        finally:
            list(gen)

    def test_config_api_does_not_leak_server_path(self, monitor_root):
        gen = _demo_app(monitor_root)
        app = next(gen)
        try:
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["csrf_token"] = "tok"
                sess["demo_authenticated"] = True
            body = client.get("/api/config").get_json()
            assert str(monitor_root) not in body["monitor_root"]
            assert body["monitor_root"].startswith("bundled demo samples")
        finally:
            list(gen)
