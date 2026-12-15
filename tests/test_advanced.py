"""
tests/test_advanced.py
-----------------------
Advanced integration tests covering two areas not tested in test_integration.py:

  TestDatabasePersistence   — verifies that data written to a real on-disk
                               SQLite database survives across two separate
                               Flask application instances, proving that
                               persistence works correctly.

  TestSchedulerIntegration  — starts the real APScheduler background thread
                               with a 1-second interval, modifies a monitored
                               file, and asserts that FIMS detects the change
                               automatically without calling /api/scan-now.
                               The scheduler is shut down cleanly after each
                               test to prevent duplicate instances.
"""

import os
import time
import pathlib
import pytest


# ===========================================================================
# TestDatabasePersistence
# ===========================================================================
class TestDatabasePersistence:
    """
    Verify that FIMS data persists in a real on-disk SQLite database across
    two separate Flask application instances.

    WHY THIS MATTERS
    ----------------
    The ordinary test suite uses sqlite:///:memory: for speed and isolation.
    This test uses a temporary file-based SQLite database to prove that:
      - SQLAlchemy writes are flushed to disk.
      - A second app instance reading the same file sees the saved data.
      - The persistence layer works correctly for the real use case.

    This test does NOT use the standard `app` fixture — it creates its own
    app instances against an isolated temp-file database so the real fims.db
    is never touched.
    """

    def _make_app(self, db_path, monitor_root_path):
        """
        Helper: create a Flask app wired to a specific SQLite file and
        a specific MONITOR_ROOT directory.
        """
        from tests.conftest import make_test_config
        from app import create_app, db as _db

        class PersistenceConfig(make_test_config(monitor_root_path)):
            # Override the in-memory URI with a real file path
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_path}"

        flask_app = create_app(config_class=PersistenceConfig)
        return flask_app, _db

    def test_data_persists_across_app_instances(self, tmp_path):
        """
        Write a MonitoredFile record via the first app instance and confirm
        the second instance reads it back from the same SQLite file.
        """
        from app import db as _db

        db_file   = tmp_path / "persistence_test.db"
        mf_root   = tmp_path / "monitor_root"
        mf_root.mkdir()
        test_file = mf_root / "persist_me.txt"
        test_file.write_text("content for persistence test", encoding="utf-8")

        # --- Instance 1: write ---
        app1, db1 = self._make_app(str(db_file), str(mf_root))
        with app1.app_context():
            db1.create_all()
            client1 = app1.test_client()
            import json
            r = client1.post(
                "/api/add-file",
                data=json.dumps({"filepath": str(test_file)}),
                content_type="application/json",
            )
            assert r.status_code == 200, f"add-file failed: {r.get_json()}"
            files = client1.get("/api/status").get_json()
            assert len(files) == 1
            saved_id       = files[0]["id"]
            saved_hash     = files[0]["baseline_hash"]
            saved_filename = files[0]["filename"]

        # --- Instance 2: read back without writing anything ---
        app2, db2 = self._make_app(str(db_file), str(mf_root))
        with app2.app_context():
            db2.create_all()   # tables already exist; this is a no-op
            from app.models import MonitoredFile
            record = db2.session.get(MonitoredFile, saved_id)
            assert record is not None, "Record must survive across app instances"
            assert record.baseline_hash == saved_hash
            assert record.filename      == saved_filename
            assert record.status        == "OK"

    def test_event_log_persists_across_app_instances(self, tmp_path):
        """
        Events written by instance 1 must be readable by instance 2.
        """
        from app import db as _db

        db_file   = tmp_path / "event_persist.db"
        mf_root   = tmp_path / "monitor_root"
        mf_root.mkdir()
        test_file = mf_root / "event_target.txt"
        test_file.write_text("original content", encoding="utf-8")

        import json

        # Instance 1: add file + modify + scan
        app1, db1 = self._make_app(str(db_file), str(mf_root))
        with app1.app_context():
            db1.create_all()
            c1 = app1.test_client()
            c1.post("/api/add-file",
                    data=json.dumps({"filepath": str(test_file)}),
                    content_type="application/json")
            test_file.write_text("modified content", encoding="utf-8")
            c1.post("/api/scan-now")

        # Instance 2: check that ADDED + MODIFIED events exist
        app2, db2 = self._make_app(str(db_file), str(mf_root))
        with app2.app_context():
            db2.create_all()
            from app.models import EventLog
            events = db2.session.query(EventLog).order_by(EventLog.id).all()
            event_types = [e.event_type for e in events]
            assert "ADDED"    in event_types, f"ADDED missing; got {event_types}"
            assert "MODIFIED" in event_types, f"MODIFIED missing; got {event_types}"


# ===========================================================================
# TestSchedulerIntegration
# ===========================================================================
class TestSchedulerIntegration:
    """
    Verify that the real APScheduler background thread detects file changes
    automatically, without any call to /api/scan-now.

    APPROACH
    --------
    1. Create an isolated Flask app with a 1-second scan interval and an
       isolated MONITOR_ROOT + in-memory database.
    2. Start the real scheduler (start_scheduler).
    3. Add an authorised file to the watchlist via the API.
    4. Modify the file on disk.
    5. Wait up to 5 seconds polling /api/status.
    6. Assert the status is MODIFIED — proving the scheduler ran and detected
       the change without any manual trigger.
    7. Shut the scheduler down cleanly.

    The scheduler instance is tracked via a module-level reference in
    scheduler.py so duplicate instances are prevented.
    """

    def test_scheduler_detects_modification_automatically(self, tmp_path):
        """
        The background scheduler must detect a file modification within
        its configured interval without any manual scan trigger.
        """
        import json
        from tests.conftest import make_test_config
        from app import create_app, db as _db
        from app.monitor.scheduler import start_scheduler

        # --- Setup: isolated app with 1-second scheduler ---
        mf_root = tmp_path / "sched_root"
        mf_root.mkdir()

        class SchedulerTestConfig(make_test_config(mf_root)):
            SCAN_INTERVAL_SECONDS = 1   # scan every 1 second
            # In-memory DB works here because we keep the same app context open
            SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"

        app = create_app(config_class=SchedulerTestConfig)
        scheduler = None

        with app.app_context():
            _db.create_all()

            # Create a monitored file inside the authorised root
            test_file = mf_root / "sched_test.txt"
            test_file.write_text("original scheduler test content", encoding="utf-8")

            client = app.test_client()

            # Register the file
            r = client.post(
                "/api/add-file",
                data=json.dumps({"filepath": str(test_file)}),
                content_type="application/json",
            )
            assert r.status_code == 200, f"add-file failed: {r.get_json()}"

            # Confirm initial status
            files = client.get("/api/status").get_json()
            assert files[0]["status"] == "OK", "File must start as OK"

            # Start the real scheduler
            scheduler = start_scheduler(app)

            # Modify the file AFTER the scheduler is running
            time.sleep(0.2)   # brief pause to let the first scan run before modify
            test_file.write_text("tampered by scheduler test", encoding="utf-8")

            # Poll for up to 5 seconds (5 × 1-second intervals)
            detected = False
            for _ in range(10):
                time.sleep(0.6)
                files = client.get("/api/status").get_json()
                if files and files[0]["status"] == "MODIFIED":
                    detected = True
                    break

            # --- Always shut down the scheduler ---
            if scheduler and scheduler.running:
                scheduler.shutdown(wait=False)

            assert detected, (
                "Scheduler did not detect the file modification within 6 seconds. "
                f"Final status: {files[0]['status'] if files else 'NO_FILES'}"
            )

    def test_scheduler_start_scheduler_returns_instance(self, tmp_path):
        """
        start_scheduler() must return the BackgroundScheduler instance
        so callers can shut it down cleanly.
        """
        from tests.conftest import make_test_config
        from app import create_app, db as _db
        from app.monitor.scheduler import start_scheduler
        from apscheduler.schedulers.background import BackgroundScheduler

        mf_root = tmp_path / "sched_root2"
        mf_root.mkdir()

        class Cfg(make_test_config(mf_root)):
            SCAN_INTERVAL_SECONDS = 60   # long interval so it doesn't fire
            SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"

        app = create_app(config_class=Cfg)
        scheduler = None
        with app.app_context():
            _db.create_all()
            scheduler = start_scheduler(app)
            assert isinstance(scheduler, BackgroundScheduler)
            assert scheduler.running
        if scheduler and scheduler.running:
            scheduler.shutdown(wait=False)
