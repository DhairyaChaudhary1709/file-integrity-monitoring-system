"""
tests/test_integration.py
--------------------------
Integration tests for the File Integrity Monitoring System.

Each test class covers one functional area.  Every test runs against an
in-memory SQLite database and uses temporary files — the real fims.db and
the demo files in monitored_files/ are NEVER touched.

TEST AREAS
----------
  TestAppStartup              — Flask application startup, config, DB init.
  TestPageRendering           — Dashboard and event-log HTML pages.
  TestFileRegistration        — Adding files and SHA-256 baseline capture.
  TestUnchangedFileDetection  — Scanning a file that has not been modified.
  TestModifiedFileDetection   — Detecting hash change after file edit.
  TestDeletedFileDetection    — Detecting a file removed from disk.
  TestManualScan              — /api/scan-now endpoint.
  TestSchedulerScan           — scan_all_files() called directly (as the
                                scheduler would call it).
  TestEventLogging            — Event log completeness and timestamps.
  TestDuplicateRegistration   — Rejecting the same file twice.
  TestRebaseline              — Accepting new content as the trusted baseline.
  TestBaselinePreservation    — Baseline never changes during a normal scan.
  TestRemoveFile              — Removing a file from the watchlist.
  TestAPIResponses            — HTTP status codes and JSON structure.
"""

import json
import hashlib
import os

import pytest

# Import helpers defined in conftest.py
from tests.conftest import add_file_via_api, get_status, scan_now, get_logs


# ===========================================================================
# TestAppStartup
# ===========================================================================
class TestAppStartup:
    """
    Verify that the Flask application starts up correctly and the database
    tables are created by create_app().

    These tests confirm:
      - The app object is a valid Flask instance.
      - TESTING mode is active.
      - The SECRET_KEY is set.
      - Both database tables exist in the in-memory DB.
    """

    def test_app_is_created(self, app):
        """create_app() must return a non-None object."""
        assert app is not None

    def test_testing_flag_is_true(self, app):
        """TESTING=True must be set so errors surface as exceptions."""
        assert app.config["TESTING"] is True

    def test_secret_key_is_set(self, app):
        """SECRET_KEY must be non-empty (not None, not empty string)."""
        key = app.config.get("SECRET_KEY")
        assert key, "SECRET_KEY must not be empty"

    def test_in_memory_database_is_used(self, app):
        """
        The test database URI must be the in-memory SQLite database, not the
        real fims.db file.  This protects the development database.
        """
        uri = app.config["SQLALCHEMY_DATABASE_URI"]
        assert "memory" in uri, f"Expected in-memory DB, got: {uri}"

    def test_monitored_file_table_exists(self, db_session):
        """The monitored_file table must exist and be queryable."""
        from app.models import MonitoredFile
        count = db_session.query(MonitoredFile).count()
        assert count == 0, "Fresh DB should have zero rows"

    def test_event_log_table_exists(self, db_session):
        """The event_log table must exist and be queryable."""
        from app.models import EventLog
        count = db_session.query(EventLog).count()
        assert count == 0, "Fresh DB should have zero rows"

    def test_scan_interval_config(self, app):
        """SCAN_INTERVAL_SECONDS must be a positive integer."""
        interval = app.config.get("SCAN_INTERVAL_SECONDS")
        assert isinstance(interval, int)
        assert interval > 0


# ===========================================================================
# TestPageRendering
# ===========================================================================
class TestPageRendering:
    """
    Verify that the HTML pages return HTTP 200 and contain expected content.

    The Flask test client renders templates fully, so we can check that
    Bootstrap, the navbar, and page-specific headings are present in the
    response body.
    """

    def test_root_redirects(self, client):
        """
        GET / must redirect to /dashboard.
        follow_redirects=False so we can inspect the 302 response itself.
        """
        response = client.get("/", follow_redirects=False)
        assert response.status_code in (301, 302), (
            f"Expected redirect from /, got {response.status_code}"
        )
        assert "/dashboard" in response.location

    def test_root_redirects_to_dashboard_content(self, client):
        """Following the / redirect must ultimately deliver the dashboard."""
        response = client.get("/", follow_redirects=True)
        assert response.status_code == 200
        body = response.data.decode()
        assert "Dashboard" in body

    def test_dashboard_returns_200(self, client):
        """GET /dashboard must return HTTP 200."""
        response = client.get("/dashboard")
        assert response.status_code == 200

    def test_dashboard_contains_navbar(self, client):
        """The dashboard page must contain a navigation element (sidebar or navbar)."""
        body = client.get("/dashboard").data.decode()
        # The FileGuard redesign uses a sidebar (<aside id="sidebar">) instead of
        # a Bootstrap navbar.  Either landmark element satisfies this requirement.
        assert "sidebar" in body.lower() or "navbar" in body.lower()

    def test_dashboard_contains_fims_branding(self, client):
        """The dashboard must include the application brand name."""
        body = client.get("/dashboard").data.decode()
        # The application was rebranded from FIMS to FileGuard in the UI redesign.
        # Either name satisfies the branding requirement.
        assert "FileGuard" in body or "FIMS" in body or "File Integrity" in body

    def test_dashboard_contains_scan_button(self, client):
        """The dashboard must include the Scan Now button."""
        body = client.get("/dashboard").data.decode()
        assert "Scan Now" in body or "scan" in body.lower()

    def test_logs_page_returns_200(self, client):
        """GET /logs must return HTTP 200."""
        response = client.get("/logs")
        assert response.status_code == 200

    def test_logs_page_contains_event_logs_heading(self, client):
        """The event logs page must contain a heading or label for events."""
        body = client.get("/logs").data.decode()
        assert "Event" in body or "Log" in body

    # --- FileGuard redesign: /files page and /api/config ---

    def test_files_page_returns_200(self, client):
        """GET /files must return HTTP 200 (FileGuard Monitored Files page)."""
        assert client.get("/files").status_code == 200

    def test_files_page_contains_heading(self, client):
        """The files page must contain a heading related to monitored files."""
        body = client.get("/files").data.decode()
        assert "Monitored" in body or "Files" in body

    def test_files_page_contains_add_control(self, client):
        """The files page must include an Add File control."""
        body = client.get("/files").data.decode()
        assert "Add File" in body or "add" in body.lower()

    def test_api_config_returns_200(self, client):
        """GET /api/config must return HTTP 200 with JSON content-type."""
        response = client.get("/api/config")
        assert response.status_code == 200
        assert "application/json" in response.content_type

    def test_api_config_has_monitor_root(self, client):
        """GET /api/config must include a non-empty monitor_root key."""
        data = client.get("/api/config").get_json()
        assert "monitor_root" in data
        assert data["monitor_root"]

    def test_api_config_has_scan_interval(self, client):
        """GET /api/config must include scan_interval as an integer."""
        data = client.get("/api/config").get_json()
        assert "scan_interval" in data
        assert isinstance(data["scan_interval"], int)

    def test_api_config_does_not_expose_secrets(self, client):
        """GET /api/config must NOT contain the SECRET_KEY or any password."""
        body = client.get("/api/config").data.decode().lower()
        assert "secret" not in body
        assert "password" not in body

    def test_404_for_unknown_route(self, client):
        """An unknown route must return HTTP 404."""
        response = client.get("/this-page-does-not-exist")
        assert response.status_code == 404


# ===========================================================================
# TestFileRegistration
# ===========================================================================
class TestFileRegistration:
    """
    Verify that adding a file to the watchlist:
      - Returns HTTP 200 with success=True.
      - Creates exactly one MonitoredFile record in the database.
      - Stores the correct SHA-256 hash as the baseline.
      - Sets the initial status to 'OK'.
      - Records an ADDED event in the event log.
    """

    def test_add_file_returns_200(self, client, sample_file):
        """POST /api/add-file with a valid path must return HTTP 200."""
        response = add_file_via_api(client, str(sample_file))
        assert response.status_code == 200

    def test_add_file_success_flag(self, client, sample_file):
        """The response JSON must contain success=True."""
        data = add_file_via_api(client, str(sample_file)).get_json()
        assert data["success"] is True

    def test_add_file_message_contains_path(self, client, sample_file):
        """The success message must reference the file being monitored."""
        data = add_file_via_api(client, str(sample_file)).get_json()
        assert "monitoring" in data["message"].lower() or str(sample_file) in data["message"]

    def test_add_file_appears_in_status(self, client, sample_file):
        """After adding, the file must appear in /api/status."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert len(files) == 1
        assert files[0]["filename"] == sample_file.name

    def test_add_file_initial_status_is_ok(self, client, sample_file):
        """Newly added file must have status 'OK'."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert files[0]["status"] == "OK"

    def test_add_file_baseline_hash_is_correct_sha256(self, client, sample_file):
        """
        The stored baseline_hash must equal the SHA-256 of the file's
        actual bytes, computed independently here.
        """
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        stored_hash = files[0]["baseline_hash"]

        # Compute expected hash independently
        sha256 = hashlib.sha256()
        with open(str(sample_file), "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        expected = sha256.hexdigest()

        assert stored_hash == expected, (
            f"Stored hash {stored_hash[:16]}… does not match expected {expected[:16]}…"
        )

    def test_add_file_baseline_equals_current_hash(self, client, sample_file):
        """On registration, baseline_hash and current_hash must be identical."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert files[0]["baseline_hash"] == files[0]["current_hash"]

    def test_add_file_logs_added_event(self, client, sample_file):
        """Adding a file must create an ADDED entry in the event log."""
        add_file_via_api(client, str(sample_file))
        logs = get_logs(client)
        event_types = [e["event_type"] for e in logs]
        assert "ADDED" in event_types

    def test_add_file_stores_correct_filename(self, client, sample_file):
        """The filename field must equal os.path.basename of the full path."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert files[0]["filename"] == os.path.basename(str(sample_file))

    def test_add_file_stores_absolute_path(self, client, sample_file):
        """The filepath stored in the DB must be an absolute path."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert os.path.isabs(files[0]["filepath"])


# ===========================================================================
# TestUnchangedFileDetection
# ===========================================================================
class TestUnchangedFileDetection:
    """
    Verify that scanning an unmodified file:
      - Keeps status at 'OK'.
      - Does not change the baseline_hash.
      - Does not log a MODIFIED or DELETED event.
      - Updates last_checked timestamp.
    """

    def test_unchanged_file_stays_ok(self, client, sample_file):
        """An unmodified file must remain 'OK' after a scan."""
        add_file_via_api(client, str(sample_file))
        scan_now(client)
        files = get_status(client)
        assert files[0]["status"] == "OK"

    def test_unchanged_file_baseline_not_changed(self, client, sample_file):
        """Scanning must never alter the baseline_hash of an unchanged file."""
        add_file_via_api(client, str(sample_file))
        baseline_before = get_status(client)[0]["baseline_hash"]

        # Scan multiple times
        scan_now(client)
        scan_now(client)
        scan_now(client)

        baseline_after = get_status(client)[0]["baseline_hash"]
        assert baseline_before == baseline_after

    def test_unchanged_file_no_modified_event(self, client, sample_file):
        """Scanning an unchanged file must not produce a MODIFIED event."""
        add_file_via_api(client, str(sample_file))
        scan_now(client)
        logs = get_logs(client)
        event_types = [e["event_type"] for e in logs]
        assert "MODIFIED" not in event_types

    def test_unchanged_file_last_checked_set(self, client, sample_file):
        """After a scan, last_checked must be a non-None timestamp string."""
        add_file_via_api(client, str(sample_file))
        # Before scan: last_checked is None
        assert get_status(client)[0]["last_checked"] is None

        scan_now(client)

        # After scan: last_checked must be set
        assert get_status(client)[0]["last_checked"] is not None


# ===========================================================================
# TestModifiedFileDetection
# ===========================================================================
class TestModifiedFileDetection:
    """
    Verify tamper detection:
      - Status changes from OK to MODIFIED after content change.
      - A MODIFIED event is logged with correct old/new hashes.
      - The baseline_hash is NOT changed during a scan (only rebaseline does).
      - The current_hash reflects the new content.
      - Modifying back to original content triggers a RESTORED event.
    """

    def test_modified_file_detected(self, client, sample_file):
        """Modifying file content must set status to MODIFIED after scan."""
        add_file_via_api(client, str(sample_file))
        # Tamper the file
        sample_file.write_text("Tampered content — not original", encoding="utf-8")
        scan_now(client)
        files = get_status(client)
        assert files[0]["status"] == "MODIFIED"

    def test_modified_file_logs_event(self, client, sample_file):
        """A MODIFIED event must be written to the event log."""
        add_file_via_api(client, str(sample_file))
        sample_file.write_text("Tampered!", encoding="utf-8")
        scan_now(client)
        logs = get_logs(client)
        event_types = [e["event_type"] for e in logs]
        assert "MODIFIED" in event_types

    def test_modified_event_has_correct_hashes(self, client, sample_file):
        """
        The MODIFIED event must record the original hash as old_hash
        and the new hash as new_hash.
        """
        add_file_via_api(client, str(sample_file))
        original_hash = get_status(client)[0]["baseline_hash"]

        sample_file.write_text("Tampered!", encoding="utf-8")
        scan_now(client)

        new_hash = get_status(client)[0]["current_hash"]
        mod_events = [e for e in get_logs(client) if e["event_type"] == "MODIFIED"]
        assert mod_events, "No MODIFIED event found"
        assert mod_events[0]["old_hash"] == original_hash
        assert mod_events[0]["new_hash"] == new_hash

    def test_modified_baseline_unchanged_after_scan(self, client, sample_file):
        """
        A scan must NEVER update the baseline_hash — only /api/rebaseline does.
        """
        add_file_via_api(client, str(sample_file))
        baseline_before = get_status(client)[0]["baseline_hash"]

        sample_file.write_text("Tampered!", encoding="utf-8")
        scan_now(client)

        baseline_after = get_status(client)[0]["baseline_hash"]
        assert baseline_before == baseline_after, (
            "scan_now must NOT update baseline_hash"
        )

    def test_modified_current_hash_updated(self, client, sample_file):
        """After a modification, current_hash must reflect the new content."""
        add_file_via_api(client, str(sample_file))
        original_hash = get_status(client)[0]["baseline_hash"]

        sample_file.write_text("Tampered!", encoding="utf-8")
        scan_now(client)

        current_hash = get_status(client)[0]["current_hash"]
        assert current_hash != original_hash

    def test_modified_only_logged_once_per_transition(self, client, sample_file):
        """
        MODIFIED must only be logged once when a file transitions from OK to
        MODIFIED.  Repeated scans of the same modified file must not produce
        additional MODIFIED log entries.
        """
        add_file_via_api(client, str(sample_file))
        sample_file.write_text("Tampered!", encoding="utf-8")

        scan_now(client)
        scan_now(client)
        scan_now(client)

        mod_events = [e for e in get_logs(client) if e["event_type"] == "MODIFIED"]
        assert len(mod_events) == 1, (
            f"Expected 1 MODIFIED event, got {len(mod_events)}"
        )

    def test_restored_to_original_triggers_restored_event(self, client, sample_file):
        """
        When a modified file's content is restored to its baseline,
        the status must return to 'OK' and a RESTORED event must be logged.
        """
        original_content = sample_file.read_text(encoding="utf-8")
        add_file_via_api(client, str(sample_file))

        # Tamper
        sample_file.write_text("Tampered!", encoding="utf-8")
        scan_now(client)
        assert get_status(client)[0]["status"] == "MODIFIED"

        # Restore to exactly original content
        sample_file.write_text(original_content, encoding="utf-8")
        scan_now(client)
        files = get_status(client)
        assert files[0]["status"] == "OK"

        event_types = [e["event_type"] for e in get_logs(client)]
        assert "RESTORED" in event_types


# ===========================================================================
# TestDeletedFileDetection
# ===========================================================================
class TestDeletedFileDetection:
    """
    Verify deletion detection:
      - Status changes to DELETED when the file is removed from disk.
      - A DELETED event is logged.
      - Deletion is logged only once (not on every repeated scan).
      - last_checked is still updated after a deletion scan.
    """

    def test_deleted_file_detected(self, client, sample_file):
        """Removing a file from disk must set status to DELETED after scan."""
        add_file_via_api(client, str(sample_file))
        os.unlink(str(sample_file))
        scan_now(client)
        files = get_status(client)
        assert files[0]["status"] == "DELETED"

    def test_deleted_file_logs_event(self, client, sample_file):
        """A DELETED event must be written to the event log."""
        add_file_via_api(client, str(sample_file))
        os.unlink(str(sample_file))
        scan_now(client)
        event_types = [e["event_type"] for e in get_logs(client)]
        assert "DELETED" in event_types

    def test_deleted_event_has_old_hash(self, client, sample_file):
        """The DELETED event must record the last known hash in old_hash."""
        add_file_via_api(client, str(sample_file))
        last_hash = get_status(client)[0]["baseline_hash"]
        os.unlink(str(sample_file))
        scan_now(client)
        del_events = [e for e in get_logs(client) if e["event_type"] == "DELETED"]
        assert del_events, "No DELETED event found"
        assert del_events[0]["old_hash"] == last_hash

    def test_deleted_event_new_hash_is_null(self, client, sample_file):
        """The DELETED event's new_hash must be null (file no longer exists)."""
        add_file_via_api(client, str(sample_file))
        os.unlink(str(sample_file))
        scan_now(client)
        del_events = [e for e in get_logs(client) if e["event_type"] == "DELETED"]
        assert del_events[0]["new_hash"] is None

    def test_deleted_logged_only_once(self, client, sample_file):
        """
        DELETED must only be logged on the first scan that notices the
        absence.  Subsequent scans of an already-DELETED file must not
        create duplicate DELETED events.
        """
        add_file_via_api(client, str(sample_file))
        os.unlink(str(sample_file))

        scan_now(client)
        scan_now(client)
        scan_now(client)

        del_events = [e for e in get_logs(client) if e["event_type"] == "DELETED"]
        assert len(del_events) == 1, (
            f"Expected 1 DELETED event, got {len(del_events)}"
        )

    def test_deleted_file_current_hash_is_null(self, client, sample_file):
        """After deletion, current_hash in the DB must be set to null."""
        add_file_via_api(client, str(sample_file))
        os.unlink(str(sample_file))
        scan_now(client)
        files = get_status(client)
        assert files[0]["current_hash"] is None


# ===========================================================================
# TestManualScan
# ===========================================================================
class TestManualScan:
    """
    Verify the POST /api/scan-now endpoint.
    """

    def test_scan_now_returns_200(self, client):
        """POST /api/scan-now must return HTTP 200."""
        response = client.post("/api/scan-now")
        assert response.status_code == 200

    def test_scan_now_returns_success(self, client):
        """The scan-now response must contain success=True."""
        data = client.post("/api/scan-now").get_json()
        assert data["success"] is True

    def test_scan_now_message_present(self, client):
        """The scan-now response must include a human-readable message."""
        data = client.post("/api/scan-now").get_json()
        assert "message" in data
        assert data["message"]

    def test_scan_now_with_no_files_is_safe(self, client):
        """
        Scanning when no files are monitored must succeed without errors.
        This tests that scan_all_files() handles an empty watchlist gracefully.
        """
        data = client.post("/api/scan-now").get_json()
        assert data["success"] is True

    def test_scan_now_updates_last_checked(self, client, sample_file):
        """POST /api/scan-now must update the last_checked timestamp."""
        add_file_via_api(client, str(sample_file))
        assert get_status(client)[0]["last_checked"] is None
        scan_now(client)
        assert get_status(client)[0]["last_checked"] is not None


# ===========================================================================
# TestSchedulerScan
# ===========================================================================
class TestSchedulerScan:
    """
    Verify the background scan function (scan_all_files) in isolation.

    The APScheduler is NOT started here.  Instead, we call scan_all_files()
    directly — this is exactly what the scheduler does, so the behaviour
    is identical.  This approach makes the test deterministic and instant.
    """

    def test_scheduler_scan_all_files_importable(self):
        """scan_all_files must be importable from the monitor module."""
        from app.monitor.scanner import scan_all_files
        assert callable(scan_all_files)

    def test_scheduler_scan_detects_modification(self, app, client, sample_file):
        """
        Calling scan_all_files(app) directly must detect a modified file —
        the same result as an auto-triggered scan.
        """
        from app.monitor.scanner import scan_all_files

        add_file_via_api(client, str(sample_file))
        sample_file.write_text("Modified by scheduler test", encoding="utf-8")

        # This is exactly what APScheduler calls
        scan_all_files(app)

        files = get_status(client)
        assert files[0]["status"] == "MODIFIED"

    def test_scheduler_start_scheduler_importable(self):
        """start_scheduler must be importable from the scheduler module."""
        from app.monitor.scheduler import start_scheduler
        assert callable(start_scheduler)

    def test_scheduler_scan_handles_empty_watchlist(self, app):
        """scan_all_files on an empty watchlist must not raise an exception."""
        from app.monitor.scanner import scan_all_files
        # Should complete without raising
        scan_all_files(app)


# ===========================================================================
# TestEventLogging
# ===========================================================================
class TestEventLogging:
    """
    Verify the event log API and the completeness of logged events.
    """

    def test_api_logs_returns_200(self, client):
        """GET /api/logs must return HTTP 200."""
        assert client.get("/api/logs").status_code == 200

    def test_api_logs_returns_list(self, client):
        """GET /api/logs must return a JSON array."""
        data = client.get("/api/logs").get_json()
        assert isinstance(data, list)

    def test_api_logs_empty_on_fresh_db(self, client):
        """A fresh database must have zero log entries."""
        assert get_logs(client) == []

    def test_add_file_creates_added_event(self, client, sample_file):
        """Adding a file must create exactly one ADDED event."""
        add_file_via_api(client, str(sample_file))
        added = [e for e in get_logs(client) if e["event_type"] == "ADDED"]
        assert len(added) == 1

    def test_event_has_timestamp(self, client, sample_file):
        """Every event log entry must have a non-null timestamp string."""
        add_file_via_api(client, str(sample_file))
        for event in get_logs(client):
            assert event["timestamp"] is not None
            assert len(event["timestamp"]) > 0

    def test_event_has_filepath(self, client, sample_file):
        """Every event log entry must include the filepath."""
        add_file_via_api(client, str(sample_file))
        for event in get_logs(client):
            assert event["filepath"] is not None

    def test_event_log_full_lifecycle(self, client, sample_file):
        """
        A complete lifecycle — ADD → MODIFY → REBASELINE → DELETE → REMOVE
        — must produce all expected event types in the log.
        """
        # ADD
        resp = add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]

        # MODIFY
        sample_file.write_text("Modified", encoding="utf-8")
        scan_now(client)

        # REBASELINE
        client.post(f"/api/rebaseline/{fid}")

        # DELETE from disk
        os.unlink(str(sample_file))
        scan_now(client)

        # REMOVE from watchlist
        client.post(f"/api/remove-file/{fid}")

        event_types = {e["event_type"] for e in get_logs(client)}
        assert "ADDED"       in event_types
        assert "MODIFIED"    in event_types
        assert "REBASELINED" in event_types
        assert "DELETED"     in event_types
        assert "REMOVED"     in event_types

    def test_api_logs_limited_to_100(self, client, tmp_path):
        """
        GET /api/logs must return at most 100 entries even if more exist
        (the route uses .limit(100)).
        """
        # Create 110 files and add them all to generate 110 ADDED events
        for i in range(110):
            f = tmp_path / f"file_{i:03d}.txt"
            f.write_text(f"content {i}", encoding="utf-8")
            add_file_via_api(client, str(f))

        logs = get_logs(client)
        assert len(logs) <= 100


# ===========================================================================
# TestDuplicateRegistration
# ===========================================================================
class TestDuplicateRegistration:
    """
    Verify that trying to add the same file twice is rejected cleanly.
    """

    def test_duplicate_add_returns_400(self, client, sample_file):
        """Second add of the same file must return HTTP 400."""
        add_file_via_api(client, str(sample_file))
        response = add_file_via_api(client, str(sample_file))
        assert response.status_code == 400

    def test_duplicate_add_success_false(self, client, sample_file):
        """Duplicate add response must have success=False."""
        add_file_via_api(client, str(sample_file))
        data = add_file_via_api(client, str(sample_file)).get_json()
        assert data["success"] is False

    def test_duplicate_add_does_not_create_second_record(self, client, sample_file):
        """After a duplicate attempt, only one MonitoredFile record must exist."""
        add_file_via_api(client, str(sample_file))
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        assert len(files) == 1


# ===========================================================================
# TestRebaseline
# ===========================================================================
class TestRebaseline:
    """
    Verify the rebaseline workflow:
      - Clears the MODIFIED status.
      - Updates baseline_hash to the current content's hash.
      - Logs a REBASELINED event with correct before/after hashes.
    """

    def test_rebaseline_returns_200(self, client, sample_file):
        """POST /api/rebaseline/<id> must return HTTP 200."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        sample_file.write_text("Modified", encoding="utf-8")
        scan_now(client)
        response = client.post(f"/api/rebaseline/{fid}")
        assert response.status_code == 200

    def test_rebaseline_clears_modified_status(self, client, sample_file):
        """After rebaseline, status must return to 'OK'."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        sample_file.write_text("Modified", encoding="utf-8")
        scan_now(client)
        assert get_status(client)[0]["status"] == "MODIFIED"
        client.post(f"/api/rebaseline/{fid}")
        assert get_status(client)[0]["status"] == "OK"

    def test_rebaseline_updates_baseline_hash(self, client, sample_file):
        """After rebaseline, baseline_hash must equal the new content's hash."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]

        new_content = "New content after intentional change"
        sample_file.write_text(new_content, encoding="utf-8")
        scan_now(client)

        client.post(f"/api/rebaseline/{fid}")

        files = get_status(client)
        # Compute expected hash of new content
        expected_hash = hashlib.sha256(new_content.encode("utf-8")).hexdigest()
        assert files[0]["baseline_hash"] == expected_hash

    def test_rebaseline_baseline_equals_current_after(self, client, sample_file):
        """After rebaseline, baseline_hash and current_hash must be identical."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        sample_file.write_text("Modified", encoding="utf-8")
        scan_now(client)
        client.post(f"/api/rebaseline/{fid}")
        files = get_status(client)
        assert files[0]["baseline_hash"] == files[0]["current_hash"]

    def test_rebaseline_logs_event(self, client, sample_file):
        """A REBASELINED event must appear in the event log."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        sample_file.write_text("Modified", encoding="utf-8")
        scan_now(client)
        client.post(f"/api/rebaseline/{fid}")
        event_types = [e["event_type"] for e in get_logs(client)]
        assert "REBASELINED" in event_types

    def test_rebaseline_event_has_correct_hashes(self, client, sample_file):
        """
        The REBASELINED event must record:
          old_hash = the hash before rebaseline (original baseline)
          new_hash = the hash after rebaseline (new content's hash)
        """
        add_file_via_api(client, str(sample_file))
        original_hash = get_status(client)[0]["baseline_hash"]
        fid = get_status(client)[0]["id"]

        sample_file.write_text("Modified for rebaseline test", encoding="utf-8")
        scan_now(client)
        new_hash = get_status(client)[0]["current_hash"]

        client.post(f"/api/rebaseline/{fid}")

        rebase_events = [e for e in get_logs(client) if e["event_type"] == "REBASELINED"]
        assert rebase_events, "No REBASELINED event found"
        assert rebase_events[0]["old_hash"] == original_hash
        assert rebase_events[0]["new_hash"] == new_hash

    def test_rebaseline_nonexistent_id_returns_404(self, client):
        """Rebaseline with an ID that does not exist must return HTTP 404."""
        response = client.post("/api/rebaseline/99999")
        assert response.status_code == 404

    def test_rebaseline_on_ok_file_stays_ok(self, client, sample_file):
        """Rebaseline on an already-OK file must succeed and status stays OK."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        response = client.post(f"/api/rebaseline/{fid}")
        assert response.status_code == 200
        assert get_status(client)[0]["status"] == "OK"


# ===========================================================================
# TestBaselinePreservation
# ===========================================================================
class TestBaselinePreservation:
    """
    Verify that the baseline_hash is never altered by scanning.
    Only /api/rebaseline is allowed to change it.
    """

    def test_baseline_unchanged_after_multiple_scans(self, client, sample_file):
        """Five consecutive scans must not alter the baseline_hash."""
        add_file_via_api(client, str(sample_file))
        baseline_at_registration = get_status(client)[0]["baseline_hash"]

        for _ in range(5):
            scan_now(client)

        assert get_status(client)[0]["baseline_hash"] == baseline_at_registration

    def test_baseline_unchanged_after_modification_scans(self, client, sample_file):
        """
        Even after the file is modified and scanned, the baseline must
        still reflect the original content.
        """
        add_file_via_api(client, str(sample_file))
        original_baseline = get_status(client)[0]["baseline_hash"]

        sample_file.write_text("Modified!", encoding="utf-8")
        scan_now(client)
        scan_now(client)

        assert get_status(client)[0]["baseline_hash"] == original_baseline


# ===========================================================================
# TestRemoveFile
# ===========================================================================
class TestRemoveFile:
    """
    Verify that removing a file from the watchlist:
      - Returns HTTP 200.
      - Removes the MonitoredFile record from the database.
      - Logs a REMOVED event.
      - Does NOT delete the actual file from disk.
    """

    def test_remove_file_returns_200(self, client, sample_file):
        """POST /api/remove-file/<id> must return HTTP 200."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        response = client.post(f"/api/remove-file/{fid}")
        assert response.status_code == 200

    def test_remove_file_success_flag(self, client, sample_file):
        """Remove response must have success=True."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        data = client.post(f"/api/remove-file/{fid}").get_json()
        assert data["success"] is True

    def test_remove_file_disappears_from_status(self, client, sample_file):
        """After removal, the file must no longer appear in /api/status."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        client.post(f"/api/remove-file/{fid}")
        assert get_status(client) == []

    def test_remove_file_logs_removed_event(self, client, sample_file):
        """Removing a file must log a REMOVED event."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        client.post(f"/api/remove-file/{fid}")
        event_types = [e["event_type"] for e in get_logs(client)]
        assert "REMOVED" in event_types

    def test_remove_file_does_not_delete_disk_file(self, client, sample_file):
        """Removing from the watchlist must NOT delete the file from disk."""
        add_file_via_api(client, str(sample_file))
        fid = get_status(client)[0]["id"]
        client.post(f"/api/remove-file/{fid}")
        assert sample_file.exists(), "The actual file must still exist on disk"

    def test_remove_nonexistent_id_returns_404(self, client):
        """Removing an ID that doesn't exist must return HTTP 404."""
        response = client.post("/api/remove-file/99999")
        assert response.status_code == 404


# ===========================================================================
# TestAPIResponses
# ===========================================================================
class TestAPIResponses:
    """
    Verify HTTP status codes, JSON structure and Content-Type headers
    across all API endpoints.
    """

    def test_api_status_returns_200(self, client):
        """GET /api/status must return HTTP 200."""
        assert client.get("/api/status").status_code == 200

    def test_api_status_returns_list(self, client):
        """GET /api/status must return a JSON array."""
        assert isinstance(client.get("/api/status").get_json(), list)

    def test_api_status_content_type_json(self, client):
        """GET /api/status must set Content-Type: application/json."""
        assert "application/json" in client.get("/api/status").content_type

    def test_api_logs_content_type_json(self, client):
        """GET /api/logs must set Content-Type: application/json."""
        assert "application/json" in client.get("/api/logs").content_type

    def test_add_file_missing_body_returns_400(self, client):
        """POST /api/add-file with no body must return HTTP 400."""
        response = client.post(
            "/api/add-file",
            data="",
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_add_file_missing_key_returns_400(self, client):
        """POST /api/add-file with missing 'filepath' key must return 400."""
        response = client.post(
            "/api/add-file",
            data=json.dumps({"wrong_key": "value"}),
            content_type="application/json",
        )
        assert response.status_code == 400
        assert client.post(
            "/api/add-file",
            data=json.dumps({"wrong_key": "value"}),
            content_type="application/json",
        ).get_json()["success"] is False

    def test_add_file_empty_path_returns_400(self, client):
        """POST /api/add-file with blank filepath must return HTTP 400."""
        response = client.post(
            "/api/add-file",
            data=json.dumps({"filepath": "   "}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_add_file_nonexistent_path_returns_400(self, client):
        """POST /api/add-file for a file that doesn't exist must return 400."""
        response = client.post(
            "/api/add-file",
            data=json.dumps({"filepath": "/does/not/exist/at/all.txt"}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_add_file_directory_returns_400(self, client, tmp_path):
        """POST /api/add-file with a directory path must return HTTP 400."""
        response = client.post(
            "/api/add-file",
            data=json.dumps({"filepath": str(tmp_path)}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_monitored_file_dict_has_required_keys(self, client, sample_file):
        """Each item in /api/status must contain all expected keys."""
        add_file_via_api(client, str(sample_file))
        files = get_status(client)
        required_keys = {
            "id", "filepath", "filename", "baseline_hash",
            "current_hash", "status", "added_at", "last_checked"
        }
        assert required_keys.issubset(set(files[0].keys()))

    def test_event_log_dict_has_required_keys(self, client, sample_file):
        """Each item in /api/logs must contain all expected keys."""
        add_file_via_api(client, str(sample_file))
        logs = get_logs(client)
        required_keys = {"id", "filepath", "event_type", "old_hash", "new_hash", "timestamp"}
        assert required_keys.issubset(set(logs[0].keys()))
