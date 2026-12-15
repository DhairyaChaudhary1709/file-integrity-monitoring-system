"""
tests/test_alert_regression.py
--------------------------------
Focused regression tests for alert deduplication, file history UI and settings.

NOTE ON IN-MEMORY SQLITE AND MULTI-SCAN TESTS
----------------------------------------------
Tests that require two sequential scans to observe different hash states
use the `file_db_*` fixtures which back the app with a real on-disk SQLite
file.  SQLite :memory: creates an isolated connection per Flask app context;
scan_all_files() commits in one context but the test client's subsequent
query opens a new connection that may see a stale snapshot.  File-based
SQLite shares state across connections correctly.  All other tests continue
to use the fast in-memory approach via the standard `client` fixture.
"""

import json
import pathlib
import pytest

from tests.conftest import (
    add_file_via_api, get_status, scan_now,
    get_alerts, get_unread_count, make_test_config,
)
from app import create_app, db as _db


# ---------------------------------------------------------------------------
# Extra fixtures: file-based SQLite for multi-scan hash-transition tests
# ---------------------------------------------------------------------------
@pytest.fixture()
def file_db_app(tmp_path):
    """Flask app backed by a real on-disk SQLite file."""
    db_file = str(tmp_path / "regression.db")
    mroot   = tmp_path / "mroot"
    mroot.mkdir()

    class FileCfg(make_test_config(mroot)):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_file}"

    flask_app = create_app(FileCfg)
    with flask_app.app_context():
        _db.create_all()
        yield flask_app
        _db.session.remove()


@pytest.fixture()
def file_db_client(file_db_app):
    return file_db_app.test_client()


@pytest.fixture()
def file_db_root(file_db_app):
    return pathlib.Path(file_db_app.config["MONITOR_ROOT"])


# ===========================================================================
# TestAlertDeduplication
# ===========================================================================
class TestAlertDeduplication:

    def test_baseline_to_first_modification_creates_one_alert(self, client, authorized_file):
        """Hash A → B: exactly one HIGH alert created."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("content B", encoding="utf-8")
        scan_now(client)
        alerts = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "HIGH"

    def test_repeated_scan_unchanged_hash_no_duplicate(self, client, authorized_file):
        """Repeated scans of unchanged hash B must not add more alerts."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("content B", encoding="utf-8")
        scan_now(client)
        scan_now(client)
        scan_now(client)
        scan_now(client)
        alerts = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]
        assert len(alerts) == 1, f"Expected 1, got {len(alerts)}"

    def test_rescan_after_mark_read_unchanged_no_duplicate(self, client, authorized_file):
        """Mark alert as read, rescan unchanged content — no new alert."""
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("content B", encoding="utf-8")
        scan_now(client)
        alert_id = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"][0]["id"]
        client.post(f"/api/alerts/{alert_id}/read")
        scan_now(client)
        scan_now(client)
        all_mod    = [a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]
        unread_mod = [a for a in all_mod if not a["is_read"]]
        assert len(unread_mod) == 0
        assert len(all_mod) == 1

    def test_new_content_change_creates_new_alert(self, file_db_client, file_db_root):
        """Hash B → hash C creates a new alert even with unread existing alert."""
        f = file_db_root / "f.txt"
        f.write_text("original", encoding="utf-8")
        add_file_via_api(file_db_client, str(f))
        f.write_text("content B", encoding="utf-8")
        scan_now(file_db_client)
        count_B = len([a for a in get_alerts(file_db_client) if a["alert_type"] == "MODIFIED"])
        assert count_B == 1
        f.write_text("content C", encoding="utf-8")
        scan_now(file_db_client)
        count_C = len([a for a in get_alerts(file_db_client) if a["alert_type"] == "MODIFIED"])
        assert count_C == 2, f"Expected 2 after B→C, got {count_C}"

    def test_new_content_after_read_alert_creates_new_alert(self, file_db_client, file_db_root):
        """Mark alert read, change content — new unread alert created."""
        f = file_db_root / "f2.txt"
        f.write_text("original", encoding="utf-8")
        add_file_via_api(file_db_client, str(f))
        f.write_text("content B", encoding="utf-8")
        scan_now(file_db_client)
        alert_id = [a for a in get_alerts(file_db_client) if a["alert_type"] == "MODIFIED"][0]["id"]
        file_db_client.post(f"/api/alerts/{alert_id}/read")
        f.write_text("content C", encoding="utf-8")
        scan_now(file_db_client)
        unread_mod = [
            a for a in get_alerts(file_db_client)
            if a["alert_type"] == "MODIFIED" and not a["is_read"]
        ]
        assert len(unread_mod) == 1, f"Expected 1 unread after B→C, got {len(unread_mod)}"

    def test_repeated_scan_of_hash_c_no_duplicate(self, file_db_client, file_db_root):
        """After B→C, repeated scans of C must not add more alerts."""
        f = file_db_root / "f3.txt"
        f.write_text("original", encoding="utf-8")
        add_file_via_api(file_db_client, str(f))
        f.write_text("content B", encoding="utf-8")
        scan_now(file_db_client)
        f.write_text("content C", encoding="utf-8")
        scan_now(file_db_client)
        scan_now(file_db_client)
        scan_now(file_db_client)
        all_mod = [a for a in get_alerts(file_db_client) if a["alert_type"] == "MODIFIED"]
        assert len(all_mod) == 2, f"Expected 2, got {len(all_mod)}"

    def test_restoration_creates_medium_alert(self, client, authorized_file):
        """Restoring file to baseline must create a MEDIUM RESTORED alert."""
        original = authorized_file.read_text(encoding="utf-8")
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        authorized_file.write_text(original, encoding="utf-8")
        scan_now(client)
        restored = [a for a in get_alerts(client) if a["alert_type"] == "RESTORED"]
        assert len(restored) >= 1
        assert restored[0]["severity"] == "MEDIUM"

    def test_restoration_status_becomes_ok(self, client, authorized_file):
        original = authorized_file.read_text(encoding="utf-8")
        add_file_via_api(client, str(authorized_file))
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        authorized_file.write_text(original, encoding="utf-8")
        scan_now(client)
        assert get_status(client)[0]["status"] == "OK"

    def test_baseline_never_changes_during_scans(self, client, authorized_file):
        """baseline_hash must never be modified by scan_all_files()."""
        add_file_via_api(client, str(authorized_file))
        orig = get_status(client)[0]["baseline_hash"]
        for content in ("tamper1", "tamper2", "tamper3"):
            authorized_file.write_text(content, encoding="utf-8")
            scan_now(client)
        assert get_status(client)[0]["baseline_hash"] == orig

    def test_no_alert_for_clean_file(self, client, authorized_file):
        """An unmodified file must never produce a MODIFIED alert."""
        add_file_via_api(client, str(authorized_file))
        for _ in range(5):
            scan_now(client)
        assert len([a for a in get_alerts(client) if a["alert_type"] == "MODIFIED"]) == 0


# ===========================================================================
# TestFileHistoryRegressions
# ===========================================================================
class TestFileHistoryRegressions:

    def test_each_hash_change_produces_history_row(self, file_db_client, file_db_root):
        """Every distinct content change must produce one FileHistory row."""
        f = file_db_root / "hist.txt"
        f.write_text("original", encoding="utf-8")
        add_file_via_api(file_db_client, str(f))
        fid = get_status(file_db_client)[0]["id"]
        f.write_text("change 1", encoding="utf-8")
        scan_now(file_db_client)
        f.write_text("change 2", encoding="utf-8")
        scan_now(file_db_client)
        data = file_db_client.get(f"/api/file-history/{fid}").get_json()
        assert len(data["history"]) == 2

    def test_history_has_correct_event_and_severity(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        h = client.get(f"/api/file-history/{fid}").get_json()["history"][0]
        assert h["event_type"] == "MODIFIED"
        assert h["severity"]   == "HIGH"

    def test_history_note_saves_and_persists(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        hid = client.get(f"/api/file-history/{fid}").get_json()["history"][0]["id"]
        resp = client.post(
            f"/api/file-history/{hid}/note",
            data=json.dumps({"classification": "expected", "notes": "Routine update"}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        e = resp.get_json()["entry"]
        assert e["classification"] == "expected"
        assert e["notes"] == "Routine update"

    def test_history_note_does_not_change_baseline(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        fid      = get_status(client)[0]["id"]
        baseline = get_status(client)[0]["baseline_hash"]
        authorized_file.write_text("tampered", encoding="utf-8")
        scan_now(client)
        hid = client.get(f"/api/file-history/{fid}").get_json()["history"][0]["id"]
        client.post(
            f"/api/file-history/{hid}/note",
            data=json.dumps({"classification": "unexpected", "notes": "Suspicious"}),
            content_type="application/json",
        )
        assert get_status(client)[0]["baseline_hash"] == baseline


# ===========================================================================
# TestFileHistoryUI
# ===========================================================================
class TestFileHistoryUI:

    def test_files_page_contains_history_modal(self, client):
        assert "historyModal" in client.get("/files").data.decode()

    def test_files_page_contains_history_table(self, client):
        assert "historyTableBody" in client.get("/files").data.decode()

    def test_files_page_contains_note_form(self, client):
        body = client.get("/files").data.decode()
        assert "historyNoteForm" in body
        assert "noteClassification" in body


# ===========================================================================
# TestSettingsPersistence
# ===========================================================================
class TestSettingsPersistence:

    def test_scan_interval_persists_across_restart(self, tmp_path):
        db_file = str(tmp_path / "persist_test.db")
        mroot   = tmp_path / "mroot"; mroot.mkdir()

        class Cfg(make_test_config(mroot)):
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_file}"

        app1 = create_app(Cfg)
        with app1.app_context():
            _db.create_all()
            assert app1.test_client().post(
                "/api/settings",
                data=json.dumps({"scan_interval": 77}),
                content_type="application/json",
            ).status_code == 200

        app2 = create_app(Cfg)
        with app2.app_context():
            _db.create_all()
            assert app2.test_client().get("/api/settings").get_json()["scan_interval"] == 77

    def test_browser_notification_pref_persists(self, tmp_path):
        db_file = str(tmp_path / "notif_test.db")
        mroot   = tmp_path / "mroot2"; mroot.mkdir()

        class Cfg(make_test_config(mroot)):
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_file}"

        app1 = create_app(Cfg)
        with app1.app_context():
            _db.create_all()
            app1.test_client().post(
                "/api/settings",
                data=json.dumps({"browser_notifications": True}),
                content_type="application/json",
            )

        app2 = create_app(Cfg)
        with app2.app_context():
            _db.create_all()
            assert app2.test_client().get("/api/settings").get_json()["browser_notifications"] is True
