"""
tests/test_advanced_monitoring.py
-----------------------------------
Tests for the advanced monitoring features added in feature/advanced-monitoring:
  - Security alert creation and severity classification
  - Duplicate alert prevention
  - Read / unread alert management
  - File change history
  - Change classification and investigation notes
  - Settings API validation
  - Scheduler interval changes
  - New page routes (/alerts, /settings)
  - New API endpoints
  - Database compatibility (new tables alongside old ones)

All tests use isolated in-memory databases and authorized temp directories.
No production files or the real fims.db are ever touched.
"""

import json
import os
import pathlib
import time

import pytest

from tests.conftest import (
    add_file_via_api, get_status, scan_now, get_logs,
    get_alerts, get_unread_count,
)


# ===========================================================================
# TestNewPageRoutes
# ===========================================================================
class TestNewPageRoutes:
    """Verify the two new HTML pages return 200 and contain expected content."""

    def test_alerts_page_returns_200(self, client):
        assert client.get("/alerts").status_code == 200

    def test_alerts_page_contains_heading(self, client):
        body = client.get("/alerts").data.decode()
        assert "Alert" in body or "alert" in body.lower()

    def test_settings_page_returns_200(self, client):
        assert client.get("/settings").status_code == 200

    def test_settings_page_contains_scan_interval(self, client):
        body = client.get("/settings").data.decode()
        assert "Scan" in body or "interval" in body.lower()


# ===========================================================================
# TestSeverityClassification
# ===========================================================================
class TestSeverityClassification:
    """Unit tests for classify_severity() in scanner.py."""

    def test_deleted_is_critical(self):
        from app.monitor.scanner import classify_severity
        assert classify_severity("DELETED") == "CRITICAL"

    def test_modified_is_high(self):
        from app.monitor.scanner import classify_severity
        assert classify_severity("MODIFIED") == "HIGH"

    def test_restored_is_medium(self):
        from app.monitor.scanner import classify_severity
        assert classify_severity("RESTORED") == "MEDIUM"

    def test_unknown_is_low(self):
        from app.monitor.scanner import classify_severity
        assert classify_severity("SOMETHING_ELSE") == "LOW"


# ===========================================================================
# TestAlertCreation
# ===========================================================================
class TestAlertCreation:
    """Verify that scan_all_files creates SecurityAlert records correctly."""

    def test_no_alert_for_unchanged_file(self, client, authorized_file):
        """Scanning an unmodified file must not create any alert."""
        add_file_via_api(client, str(authorized_file))
        scan_now(client)
        assert get_unread_count(client) == 0

    def test_modified_file_creates_high_alert(self, client, authorized_file):
        """Modifying a file must create a HIGH-severity alert."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        alerts = get_alerts(client, severity="HIGH")
        assert len(alerts) >= 1
        assert alerts[0]["alert_type"] == "MODIFIED"
        assert alerts[0]["severity"]   == "HIGH"

    def test_deleted_file_creates_critical_alert(self, client, authorized_file):
        """Deleting a file must create a CRITICAL-severity alert."""
        add_file_via_api(client, str(authorized_file))
        os.unlink(str(authorized_file))
        scan_now(client)

        alerts = get_alerts(client, severity="CRITICAL")
        assert len(alerts) >= 1
        assert alerts[0]["alert_type"] == "DELETED"
        assert alerts[0]["severity"]   == "CRITICAL"

    def test_restored_file_creates_medium_alert(self, client, authorized_file):
        """A file returning to its baseline hash must create a MEDIUM alert."""
        original = authorized_file.read_text(encoding="utf-8")
        add_file_via_api(client, str(authorized_file))

        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        authorized_file.write_text(original, encoding="utf-8")
        scan_now(client)

        alerts = get_alerts(client, severity="MEDIUM")
        assert any(a["alert_type"] == "RESTORED" for a in alerts)

    def test_alert_has_correct_filepath(self, client, authorized_file):
        """Alert must reference the correct filepath."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        alerts = get_alerts(client)
        mod_alerts = [a for a in alerts if a["alert_type"] == "MODIFIED"]
        assert mod_alerts
        assert mod_alerts[0]["filepath"] == str(authorized_file.resolve())

    def test_alert_has_timestamp(self, client, authorized_file):
        """Every alert must have a non-null created_at timestamp."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        for a in get_alerts(client):
            assert a["created_at"] is not None


# ===========================================================================
# TestDuplicateAlertPrevention
# ===========================================================================
class TestDuplicateAlertPrevention:
    """
    Verify that scanning the same unchanged incident multiple times does not
    create duplicate alerts.
    """

    def test_repeated_scan_of_modified_file_creates_one_alert(self, client, authorized_file):
        """Three scans of the same modified file must produce exactly one HIGH alert."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")

        scan_now(client)
        scan_now(client)
        scan_now(client)

        alerts = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]
        assert len(alerts) == 1, f"Expected 1 MODIFIED alert, got {len(alerts)}"

    def test_repeated_scan_of_deleted_file_creates_one_alert(self, client, authorized_file):
        """Three scans of a deleted file must produce exactly one CRITICAL alert."""
        add_file_via_api(client, str(authorized_file))
        os.unlink(str(authorized_file))

        scan_now(client)
        scan_now(client)
        scan_now(client)

        alerts = [a for a in get_alerts(client) if a["alert_type"] == "DELETED"]
        assert len(alerts) == 1, f"Expected 1 DELETED alert, got {len(alerts)}"

    def test_new_alert_created_after_rebaseline(self, client, authorized_file):
        """
        After a user re-baselines a file, the old MODIFIED alert is implicitly
        resolved (it was 'read' as part of a decision).  A subsequent modification
        should be able to create a fresh alert.
        """
        add_file_via_api(client, str(authorized_file))

        # First modification
        authorized_file.write_text("modification 1", encoding="utf-8")
        scan_now(client)
        fid = get_status(client)[0]["id"]

        # Mark the alert as read (simulating user acknowledgement)
        alerts_before = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]
        assert alerts_before
        client.post(f"/api/alerts/{alerts_before[0]['id']}/read")

        # Rebaseline
        client.post(f"/api/rebaseline/{fid}")

        # Second distinct modification
        authorized_file.write_text("modification 2", encoding="utf-8")
        scan_now(client)

        # A new unread MODIFIED alert must exist
        new_alerts = [a for a in get_alerts(client, is_read="false") if a["alert_type"] == "MODIFIED"]
        assert len(new_alerts) >= 1


# ===========================================================================
# TestAlertReadUnread
# ===========================================================================
class TestAlertReadUnread:
    """Verify read/unread alert management."""

    def test_new_alert_is_unread(self, client, authorized_file):
        """A freshly created alert must have is_read=False."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        alerts = get_alerts(client)
        mod = [a for a in alerts if a["alert_type"] == "MODIFIED"]
        assert mod
        assert mod[0]["is_read"] is False

    def test_unread_count_increments(self, client, authorized_file):
        """Unread count must increase after a new alert is created."""
        assert get_unread_count(client) == 0
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        assert get_unread_count(client) >= 1

    def test_mark_alert_read(self, client, authorized_file):
        """Marking an alert as read must set is_read=True."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        alert_id = get_alerts(client)[0]["id"]
        response = client.post(f"/api/alerts/{alert_id}/read")
        assert response.status_code == 200
        assert response.get_json()["success"] is True

        updated = get_alerts(client)
        target  = next(a for a in updated if a["id"] == alert_id)
        assert target["is_read"] is True

    def test_mark_all_read(self, client, authorized_file, monitor_root):
        """Mark-all-read must set every alert's is_read=True."""
        # Create two alerts with two different files
        f2 = monitor_root / "second.txt"
        f2.write_text("second file", encoding="utf-8")

        add_file_via_api(client, str(authorized_file))
        add_file_via_api(client, str(f2))
        authorized_file.write_text("tampered 1", encoding="utf-8")
        f2.write_text("tampered 2", encoding="utf-8")
        scan_now(client)

        assert get_unread_count(client) >= 2

        response = client.post("/api/alerts/read-all")
        assert response.status_code == 200
        assert get_unread_count(client) == 0

    def test_mark_nonexistent_alert_returns_404(self, client):
        """Marking a non-existent alert as read must return 404."""
        assert client.post("/api/alerts/99999/read").status_code == 404

    def test_filter_unread_alerts(self, client, authorized_file):
        """The is_read=false filter must return only unread alerts."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)

        # Mark it read
        alerts = get_alerts(client)
        client.post(f"/api/alerts/{alerts[0]['id']}/read")

        # Filter for unread — should be empty now
        unread = get_alerts(client, is_read="false")
        assert all(not a["is_read"] for a in unread)


# ===========================================================================
# TestFileHistory
# ===========================================================================
class TestFileHistory:
    """Verify FileHistory records are created and queryable."""

    def test_history_created_on_modification(self, client, authorized_file):
        """Modifying a file must create a FileHistory entry."""
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]

        authorized_file.write_text("modified", encoding="utf-8")
        scan_now(client)

        response = client.get(f"/api/file-history/{fid}")
        assert response.status_code == 200
        data = response.get_json()
        assert len(data["history"]) >= 1
        assert data["history"][0]["event_type"] == "MODIFIED"

    def test_history_has_severity(self, client, authorized_file):
        """Every history entry must include a severity field."""
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("modified", encoding="utf-8")
        scan_now(client)

        data = client.get(f"/api/file-history/{fid}").get_json()
        for h in data["history"]:
            assert h["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    def test_history_default_classification_is_unclassified(self, client, authorized_file):
        """New history entries must default to 'unclassified'."""
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("modified", encoding="utf-8")
        scan_now(client)

        data = client.get(f"/api/file-history/{fid}").get_json()
        for h in data["history"]:
            assert h["classification"] == "unclassified"

    def test_history_nonexistent_file_returns_404(self, client):
        assert client.get("/api/file-history/99999").status_code == 404


# ===========================================================================
# TestFileHistoryNote
# ===========================================================================
class TestFileHistoryNote:
    """Verify investigation notes and classification on FileHistory entries."""

    def _get_first_history_id(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("modified", encoding="utf-8")
        scan_now(client)
        data = client.get(f"/api/file-history/{fid}").get_json()
        return data["history"][0]["id"]

    def test_save_investigation_note(self, client, authorized_file):
        """Saving a note must persist and be returned in the response."""
        hid = self._get_first_history_id(client, authorized_file)
        response = client.post(
            f"/api/file-history/{hid}/note",
            data=json.dumps({"classification": "expected", "notes": "Routine update"}),
            content_type="application/json",
        )
        assert response.status_code == 200
        entry = response.get_json()["entry"]
        assert entry["classification"] == "expected"
        assert entry["notes"] == "Routine update"

    def test_classification_values_validated(self, client, authorized_file):
        """An invalid classification value must return HTTP 400."""
        hid = self._get_first_history_id(client, authorized_file)
        response = client.post(
            f"/api/file-history/{hid}/note",
            data=json.dumps({"classification": "MALICIOUS_VALUE"}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_note_does_not_change_baseline(self, client, authorized_file):
        """
        Adding a note to a history entry must NOT change the file's baseline_hash.
        Classification is a user label, not a rebaseline action.
        """
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        baseline_before = get_status(client)[0]["baseline_hash"]

        authorized_file.write_text("modified", encoding="utf-8")
        scan_now(client)
        data = client.get(f"/api/file-history/{fid}").get_json()
        hid  = data["history"][0]["id"]

        client.post(
            f"/api/file-history/{hid}/note",
            data=json.dumps({"classification": "unexpected", "notes": "Suspicious"}),
            content_type="application/json",
        )
        assert get_status(client)[0]["baseline_hash"] == baseline_before, \
            "Adding a note must NEVER modify baseline_hash"

    def test_history_note_nonexistent_returns_404(self, client):
        response = client.post(
            "/api/file-history/99999/note",
            data=json.dumps({"classification": "expected"}),
            content_type="application/json",
        )
        assert response.status_code == 404


# ===========================================================================
# TestSettingsAPI
# ===========================================================================
class TestSettingsAPI:
    """Verify the settings read/write API."""

    def test_get_settings_returns_200(self, client):
        response = client.get("/api/settings")
        assert response.status_code == 200
        assert "application/json" in response.content_type

    def test_get_settings_has_required_keys(self, client):
        data = client.get("/api/settings").get_json()
        for key in ("scan_interval", "scan_interval_min", "scan_interval_max",
                    "browser_notifications", "scheduler_running", "monitor_root"):
            assert key in data, f"Missing key: {key}"

    def test_get_settings_no_secrets(self, client):
        body = client.get("/api/settings").data.decode().lower()
        # Check that the response does not contain sensitive key names
        # (the MONITOR_ROOT path may contain words like "monitor" but not these)
        assert '"secret_key"'    not in body
        assert '"password"'      not in body
        assert '"database_url"'  not in body
        assert '"sqlalchemy_'    not in body

    def test_set_valid_scan_interval(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"scan_interval": 60}),
            content_type="application/json",
        )
        assert response.status_code == 200
        assert response.get_json()["success"] is True

    def test_set_interval_below_minimum_rejected(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"scan_interval": 2}),   # below 5-second minimum
            content_type="application/json",
        )
        assert response.status_code == 400
        assert response.get_json()["success"] is False

    def test_set_interval_above_maximum_rejected(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"scan_interval": 9999}),   # above 3600-second max
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_set_non_integer_interval_rejected(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"scan_interval": "fast"}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_set_browser_notifications(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"browser_notifications": True}),
            content_type="application/json",
        )
        assert response.status_code == 200

    def test_settings_persist(self, client):
        """An interval change must be readable back via GET /api/settings."""
        client.post(
            "/api/settings",
            data=json.dumps({"scan_interval": 120}),
            content_type="application/json",
        )
        data = client.get("/api/settings").get_json()
        assert data["scan_interval"] == 120

    def test_empty_body_returns_400(self, client):
        response = client.post("/api/settings", data="", content_type="application/json")
        assert response.status_code == 400

    def test_no_recognised_keys_returns_400(self, client):
        response = client.post(
            "/api/settings",
            data=json.dumps({"unknown_key": "value"}),
            content_type="application/json",
        )
        assert response.status_code == 400


# ===========================================================================
# TestSchedulerReschedule
# ===========================================================================
class TestSchedulerReschedule:
    """Verify scheduler interval changes via the settings API."""

    def test_reschedule_via_settings_api(self, app, client):
        """
        Saving a new scan_interval must reschedule the job without
        creating a duplicate scheduler.
        """
        from app.monitor.scheduler import start_scheduler

        # Start a real scheduler for this test
        scheduler = start_scheduler(app)

        try:
            response = client.post(
                "/api/settings",
                data=json.dumps({"scan_interval": 15}),
                content_type="application/json",
            )
            assert response.status_code == 200

            # Verify the job now has the new interval
            from app.monitor.scheduler import get_scheduler_status
            status = get_scheduler_status(app)
            assert status["running"] is True
            assert status["interval"] == 15
        finally:
            if scheduler and scheduler.running:
                scheduler.shutdown(wait=False)

    def test_no_duplicate_scheduler_created(self, app):
        """Calling start_scheduler twice must return the same instance."""
        from app.monitor.scheduler import start_scheduler

        scheduler1 = start_scheduler(app)
        scheduler2 = start_scheduler(app)   # second call — must be idempotent
        assert scheduler1 is scheduler2, \
            "start_scheduler() must return the existing instance, not create a second one"
        if scheduler1 and scheduler1.running:
            scheduler1.shutdown(wait=False)


# ===========================================================================
# TestDatabaseCompatibility
# ===========================================================================
class TestDatabaseCompatibility:
    """
    Verify that the new tables are created alongside the existing tables and
    that existing MonitoredFile and EventLog data is preserved.
    """

    def test_all_tables_exist(self, db_session):
        """All five tables must be queryable on a fresh in-memory database."""
        from app.models import MonitoredFile, EventLog, SecurityAlert, FileHistory, AppSetting
        for model in (MonitoredFile, EventLog, SecurityAlert, FileHistory, AppSetting):
            count = db_session.query(model).count()
            assert count == 0, f"{model.__tablename__} must start empty"

    def test_existing_monitored_files_preserved(self, client, authorized_file):
        """Adding and scanning files must not corrupt existing MonitoredFile rows."""
        add_file_via_api(client, str(authorized_file))
        scan_now(client)
        files = get_status(client)
        assert len(files) == 1
        assert files[0]["status"] == "OK"
        assert files[0]["baseline_hash"] is not None

    def test_existing_event_log_preserved(self, client, authorized_file):
        """EventLog entries must still be created correctly alongside new tables."""
        add_file_via_api(client, str(authorized_file))
        scan_now(client)
        logs = get_logs(client)
        assert any(e["event_type"] == "ADDED" for e in logs)

    def test_app_setting_get_default(self, app):
        """AppSetting.get() must return the default when key does not exist."""
        from app.models import AppSetting
        with app.app_context():
            val = AppSetting.get("nonexistent_key", "default_value")
            assert val == "default_value"

    def test_app_setting_set_and_get(self, app):
        """AppSetting.set() must persist and AppSetting.get() must retrieve it."""
        from app.models import AppSetting
        with app.app_context():
            AppSetting.set("test_key", "test_value")
            assert AppSetting.get("test_key") == "test_value"

    def test_app_setting_update(self, app):
        """Calling AppSetting.set() twice must update the value, not duplicate the row."""
        from app.models import AppSetting
        from app import db
        with app.app_context():
            AppSetting.set("update_key", "first")
            AppSetting.set("update_key", "second")
            count = db.session.query(AppSetting).filter_by(key="update_key").count()
            assert count == 1, "Updating a setting must not create a duplicate row"
            assert AppSetting.get("update_key") == "second"
