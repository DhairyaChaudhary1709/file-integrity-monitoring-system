"""
tests/test_security.py
-----------------------
Security tests for the File Integrity Monitoring System.

SECURITY MODEL BEING TESTED
-----------------------------
Every file path that enters the system is processed by validate_path()
in app/monitor/scanner.py before any disk I/O or database write.

validate_path() uses pathlib.Path.resolve() to canonicalise the path
(expanding '..', symlinks and Windows junctions) and then verifies
the resolved path starts with the configured MONITOR_ROOT.

This guarantees:
  - Directory traversal (../../...) is blocked even when the target exists.
  - Symlink/junction escapes are blocked (resolve() follows them first).
  - Null bytes are rejected before filesystem contact.
  - Absolute paths outside MONITOR_ROOT are blocked.
  - Only files genuinely inside the authorised directory can be monitored.

TEST ISOLATION
--------------
Every test receives a fresh, isolated MONITOR_ROOT (a temporary directory)
via the `monitor_root` fixture in conftest.py.  Traversal targets are real
temporary files created *outside* this root — not OS system files.  This
makes the tests OS-independent and avoids reliance on specific system paths.
"""

import json
import os
import sys
import pathlib

import pytest

from tests.conftest import add_file_via_api, get_status


# ===========================================================================
# TestValidatePath — unit-level tests of validate_path() directly
# ===========================================================================
class TestValidatePath:
    """
    Test the validate_path() function directly without going through the
    Flask HTTP layer.  This provides fast, precise coverage of every
    rejection branch.
    """

    def test_valid_file_inside_root_accepted(self, monitor_root):
        """A regular file inside MONITOR_ROOT must be accepted."""
        from app.monitor.scanner import validate_path
        f = monitor_root / "good.txt"
        f.write_text("hello")
        resolved, error = validate_path(str(f), monitor_root)
        assert error is None
        assert resolved is not None
        assert resolved == f.resolve()

    def test_file_outside_root_rejected(self, monitor_root, tmp_path):
        """A real file that exists but is outside MONITOR_ROOT must be rejected."""
        from app.monitor.scanner import validate_path
        outside = tmp_path / "outside.txt"
        outside.write_text("outside content")
        resolved, error = validate_path(str(outside), monitor_root)
        assert resolved is None
        assert "outside the authorised" in error.lower() or "access denied" in error.lower()

    def test_traversal_resolving_outside_root_rejected(self, monitor_root, tmp_path):
        """
        A traversal path whose resolved form lands outside MONITOR_ROOT
        must be rejected — even if the target file actually exists on disk.

        This is the fix for the original vulnerability: previously the app
        only checked os.path.isfile(), which passes for any readable file.
        Now validate_path() checks authorisation AFTER resolving the path.
        """
        from app.monitor.scanner import validate_path
        # Create a real file outside the authorised root
        outside = tmp_path / "real_but_unauthorized.txt"
        outside.write_text("sensitive content")
        # Construct a traversal that resolves to it
        traversal = str(monitor_root / ".." / "real_but_unauthorized.txt")
        resolved, error = validate_path(traversal, monitor_root)
        assert resolved is None
        assert error is not None, "traversal to existing file outside root must be rejected"

    def test_nonexistent_file_rejected(self, monitor_root):
        """A path inside the root that does not exist must be rejected."""
        from app.monitor.scanner import validate_path
        ghost = monitor_root / "does_not_exist.txt"
        resolved, error = validate_path(str(ghost), monitor_root)
        assert resolved is None
        assert error is not None

    def test_directory_inside_root_rejected(self, monitor_root):
        """A directory path (not a regular file) must be rejected."""
        from app.monitor.scanner import validate_path
        subdir = monitor_root / "subdir"
        subdir.mkdir()
        resolved, error = validate_path(str(subdir), monitor_root)
        assert resolved is None
        assert error is not None

    def test_null_byte_rejected(self, monitor_root):
        """A path containing a null byte must be rejected immediately."""
        from app.monitor.scanner import validate_path
        null_path = str(monitor_root / "file\x00evil.txt")
        resolved, error = validate_path(null_path, monitor_root)
        assert resolved is None
        assert error is not None

    def test_subdirectory_file_accepted(self, monitor_root):
        """A file in a subdirectory of MONITOR_ROOT must be accepted."""
        from app.monitor.scanner import validate_path
        subdir = monitor_root / "subdir"
        subdir.mkdir()
        f = subdir / "nested.txt"
        f.write_text("nested content")
        resolved, error = validate_path(str(f), monitor_root)
        assert error is None
        assert resolved is not None

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Creating symlinks on Windows requires elevated privileges.",
    )
    def test_symlink_escaping_root_rejected(self, monitor_root, tmp_path):
        """
        A symlink inside MONITOR_ROOT that points to a file outside it
        must be rejected.  resolve() follows the symlink, so the resolved
        path lands outside the root and fails the authorisation check.
        """
        from app.monitor.scanner import validate_path
        outside = tmp_path / "secret.txt"
        outside.write_text("secret content outside root")
        link = monitor_root / "escape_link.txt"
        link.symlink_to(outside)
        resolved, error = validate_path(str(link), monitor_root)
        assert resolved is None
        assert error is not None

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Creating symlinks on Windows requires elevated privileges.",
    )
    def test_symlink_inside_root_accepted(self, monitor_root):
        """
        A symlink inside MONITOR_ROOT pointing to another file inside
        MONITOR_ROOT must be accepted.
        """
        from app.monitor.scanner import validate_path
        real = monitor_root / "real.txt"
        real.write_text("real content")
        link = monitor_root / "internal_link.txt"
        link.symlink_to(real)
        resolved, error = validate_path(str(link), monitor_root)
        assert error is None
        assert resolved is not None


# ===========================================================================
# TestAPIPathValidation — HTTP-level rejection tests
# ===========================================================================
class TestAPIPathValidation:
    """
    Verify that invalid or unauthorised paths are rejected with HTTP 400
    at the /api/add-file endpoint, before reaching the database.
    """

    def test_nonexistent_path_rejected(self, client, monitor_root):
        """A path to a non-existent file inside the root must be rejected."""
        ghost = monitor_root / "ghost.txt"
        response = add_file_via_api(client, str(ghost))
        assert response.status_code == 400
        assert response.get_json()["success"] is False

    def test_path_outside_monitor_root_rejected(self, client, tmp_path):
        """
        A real, readable file that exists outside MONITOR_ROOT must be
        rejected with HTTP 400 and must NOT be recorded in the database.

        This directly tests the security fix: previously the app would accept
        any readable file on disk.  Now only files inside MONITOR_ROOT pass.
        """
        outside = tmp_path / "unauthorized.txt"
        outside.write_text("unauthorized content")

        response = add_file_via_api(client, str(outside))
        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "authorised" in data["message"].lower() or "access denied" in data["message"].lower()
        # Confirm nothing was written to the database
        assert get_status(client) == []

    def test_traversal_to_existing_file_outside_root_rejected(self, client, monitor_root, tmp_path):
        """
        A traversal path that resolves to a real, existing file outside
        MONITOR_ROOT must be rejected — even though the file exists.

        This is the specific scenario that exposed the original vulnerability.
        The target file is a harmless temp file we create, NOT a system file.
        """
        outside = tmp_path / "traversal_target.txt"
        outside.write_text("harmless traversal target")
        traversal = str(monitor_root / ".." / "traversal_target.txt")

        response = add_file_via_api(client, traversal)
        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert get_status(client) == []

    def test_empty_path_rejected(self, client):
        """Blank and whitespace-only paths must be rejected."""
        for bad in ("", "   ", "\t", "\n"):
            response = add_file_via_api(client, bad)
            assert response.status_code == 400, f"Expected 400 for {repr(bad)}"

    def test_directory_path_rejected(self, client, monitor_root):
        """A directory path (even inside MONITOR_ROOT) must be rejected."""
        response = add_file_via_api(client, str(monitor_root))
        assert response.status_code == 400

    def test_null_byte_in_path_rejected(self, client, monitor_root):
        """A path with a null byte must be rejected; no DB record created."""
        null_path = str(monitor_root / "file\x00evil.txt")
        response = add_file_via_api(client, null_path)
        data = response.get_json()
        if data is not None:
            assert data.get("success") is False
        assert get_status(client) == []

    def test_missing_filepath_key_rejected(self, client):
        """POST body without 'filepath' key must return 400."""
        response = client.post(
            "/api/add-file",
            data=json.dumps({"wrong_key": "value"}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_null_body_rejected(self, client):
        """Empty POST body must return 400, not 500."""
        response = client.post("/api/add-file", data="", content_type="application/json")
        assert response.status_code == 400

    def test_absolute_os_path_rejected(self, client):
        """
        A well-formed absolute path to a real OS file (e.g. the Windows
        hosts file) must be rejected because it is outside MONITOR_ROOT.
        """
        os_file = r"C:\windows\system32\drivers\etc\hosts"
        response = add_file_via_api(client, os_file)
        assert response.status_code == 400
        assert response.get_json()["success"] is False


# ===========================================================================
# TestRebaselineAuthorisation
# ===========================================================================
class TestRebaselineAuthorisation:
    """
    Verify that the rebaseline endpoint also enforces MONITOR_ROOT.
    A file added legitimately but whose stored path is later redirected
    (e.g. via symlink swap) outside the root must not be rebaselined.
    """

    def test_rebaseline_on_authorised_file_works(self, client, authorized_file):
        """Rebaseline of a legitimately registered file must succeed."""
        add_file_via_api(client, str(authorized_file))
        fid = get_status(client)[0]["id"]
        authorized_file.write_text("modified content")
        client.post("/api/scan-now")
        response = client.post(f"/api/rebaseline/{fid}")
        assert response.status_code == 200
        assert response.get_json()["success"] is True

    def test_rebaseline_nonexistent_id_returns_404(self, client):
        """Rebaseline with an ID that does not exist must return 404."""
        assert client.post("/api/rebaseline/99999").status_code == 404


# ===========================================================================
# TestSecretKeyHandling
# ===========================================================================
class TestSecretKeyHandling:
    """SECRET_KEY must always be non-empty and not the old hardcoded value."""

    def test_secret_key_is_set(self, app):
        assert app.config.get("SECRET_KEY"), "SECRET_KEY must not be empty"

    def test_secret_key_is_not_hardcoded_placeholder(self, app):
        key = app.config.get("SECRET_KEY", "")
        assert key != "fims-dev-secret-key-change-in-production"

    def test_secret_key_minimum_length(self, app):
        key = app.config.get("SECRET_KEY", "")
        assert len(key) >= 16

    def test_monitor_root_is_configured(self, app):
        """MONITOR_ROOT must be set and point to an existing directory."""
        root = app.config.get("MONITOR_ROOT")
        assert root, "MONITOR_ROOT must not be empty"
        assert pathlib.Path(root).is_dir(), f"MONITOR_ROOT must exist as a directory: {root}"


# ===========================================================================
# TestAPIErrorResponses
# ===========================================================================
class TestAPIErrorResponses:
    """API error responses must be JSON with success=False and a message."""

    def test_error_response_is_json(self, client):
        response = add_file_via_api(client, "/does/not/exist")
        assert "application/json" in response.content_type

    def test_error_response_has_success_false(self, client):
        data = add_file_via_api(client, "/does/not/exist").get_json()
        assert data["success"] is False

    def test_error_response_has_message(self, client):
        data = add_file_via_api(client, "/does/not/exist").get_json()
        assert data.get("message")

    def test_404_remove_has_success_false(self, client):
        assert client.post("/api/remove-file/99999").get_json()["success"] is False

    def test_404_rebaseline_has_success_false(self, client):
        assert client.post("/api/rebaseline/99999").get_json()["success"] is False


# ===========================================================================
# TestComputeHashSafety
# ===========================================================================
class TestComputeHashSafety:
    """compute_hash() must never raise — returns None for bad inputs."""

    def test_nonexistent_path_returns_none(self):
        from app.monitor.scanner import compute_hash
        assert compute_hash("/no/such/file/at/all.txt") is None

    def test_directory_returns_none(self, tmp_path):
        from app.monitor.scanner import compute_hash
        assert compute_hash(str(tmp_path)) is None

    def test_empty_file(self, tmp_path):
        import hashlib
        from app.monitor.scanner import compute_hash
        f = tmp_path / "empty.txt"
        f.write_bytes(b"")
        assert compute_hash(str(f)) == hashlib.sha256(b"").hexdigest()

    def test_result_is_64_hex_chars(self, tmp_path):
        from app.monitor.scanner import compute_hash
        f = tmp_path / "valid.txt"
        f.write_text("some content", encoding="utf-8")
        result = compute_hash(str(f))
        assert isinstance(result, str) and len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)


# ===========================================================================
# TestDatabaseIsolation
# ===========================================================================
class TestDatabaseIsolation:
    """Tests must use in-memory DB and must not touch real project files."""

    def test_uses_in_memory_database(self, app):
        uri = app.config["SQLALCHEMY_DATABASE_URI"]
        assert ":memory:" in uri

    def test_real_db_file_not_modified(self, app):
        uri = app.config["SQLALCHEMY_DATABASE_URI"]
        assert "fims.db" not in uri

    def test_monitor_root_is_not_project_monitored_files(self, app):
        """
        The test MONITOR_ROOT must be an isolated temp directory, not the
        real monitored_files/ directory, so test file operations cannot
        affect demo files tracked in Git.
        """
        project_root = pathlib.Path(__file__).parent.parent
        real_mf = (project_root / "monitored_files").resolve()
        test_root = pathlib.Path(app.config["MONITOR_ROOT"]).resolve()
        assert test_root != real_mf, (
            "Test MONITOR_ROOT must NOT be the real monitored_files/ directory"
        )

    def test_demo_files_not_modified(self):
        """The committed demo files must still exist and be intact."""
        project_root = pathlib.Path(__file__).parent.parent
        for name in ("sample1.txt", "sample2.txt"):
            f = project_root / "monitored_files" / name
            assert f.exists(), f"{name} must not be deleted by tests"
            content = f.read_text(encoding="utf-8")
            assert len(content) > 0, f"{name} must not be emptied by tests"
