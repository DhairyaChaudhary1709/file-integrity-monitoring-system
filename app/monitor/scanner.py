"""
app/monitor/scanner.py
----------------------
Core file integrity logic.

PUBLIC FUNCTIONS
----------------
  validate_path(filepath, monitor_root) - Authorisation check using pathlib.
  compute_hash(filepath)                - SHA-256 hex digest of a file.
  add_file(filepath)                    - Register a file and capture its baseline.
  scan_all_files(app)                   - Scan every monitored file for changes.

SECURITY MODEL
--------------
Every file path that enters the system passes through validate_path() before
any disk I/O or database write occurs.  validate_path() uses pathlib.Path.resolve()
to canonicalise the path (eliminating '..', symlinks and Windows junctions), then
checks that the result sits inside the configured MONITOR_ROOT directory.

ALERT CREATION
--------------
scan_all_files() creates SecurityAlert and FileHistory records alongside the
existing EventLog entries when a change is detected.  Duplicate alerts are
prevented: if an unresolved (is_read=False) alert already exists for the same
(filepath, alert_type) pair, no new alert is created for that incident.
"""

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path


def _utcnow():
    """Return the current UTC time as a timezone-aware datetime."""
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Severity classification
# ---------------------------------------------------------------------------
def classify_severity(event_type):
    """
    Map an event type to a SecurityAlert severity level.

    Classification rules (see SecurityAlert docstring for full rationale):
      DELETED   → CRITICAL  (complete loss of monitored asset)
      MODIFIED  → HIGH      (potential tampering or unauthorised change)
      RESTORED  → MEDIUM    (hash back to baseline — may indicate rollback)
      others    → LOW
    """
    return {
        "DELETED":  "CRITICAL",
        "MODIFIED": "HIGH",
        "RESTORED": "MEDIUM",
    }.get(event_type, "LOW")


def _alert_message(event_type, filename):
    """Return a human-readable alert description."""
    msgs = {
        "DELETED":  f"File '{filename}' has been deleted from disk.",
        "MODIFIED": f"File '{filename}' hash does not match the trusted baseline.",
        "RESTORED": f"File '{filename}' hash has returned to its baseline value.",
    }
    return msgs.get(event_type, f"Integrity event '{event_type}' detected for '{filename}'.")


def _ensure_alert(db, filepath, filename, event_type, old_hash, new_hash, force=False):
    """
    Create a SecurityAlert only if no unresolved alert already exists
    for this (filepath, alert_type) pair — unless force=True.

    force=True is used when is_new_incident detected a genuine content change
    (hash B → hash C) so we always record the new event, even if an older
    unread alert for the same type still exists.

    Returns True if a new alert was created, False if a duplicate was skipped.
    """
    from app.models import SecurityAlert

    if not force:
        existing = (
            SecurityAlert.query
            .filter_by(filepath=filepath, alert_type=event_type, is_read=False)
            .first()
        )
        if existing:
            return False   # duplicate — skip

    severity = classify_severity(event_type)
    alert = SecurityAlert(
        filepath=filepath,
        filename=filename,
        alert_type=event_type,
        severity=severity,
        message=_alert_message(event_type, filename),
        old_hash=old_hash,
        new_hash=new_hash,
        is_read=False,
    )
    db.session.add(alert)
    return True


def _add_history(db, filepath, filename, event_type, old_hash, new_hash):
    """Write one FileHistory record for each detected change."""
    from app.models import FileHistory

    db.session.add(FileHistory(
        filepath=filepath,
        filename=filename,
        event_type=event_type,
        severity=classify_severity(event_type),
        old_hash=old_hash,
        new_hash=new_hash,
        classification="unclassified",
        notes=None,
    ))


# ---------------------------------------------------------------------------
# validate_path
# ---------------------------------------------------------------------------
def validate_path(filepath, monitor_root):
    """
    Check that filepath is a regular file inside monitor_root.

    Args:
        filepath     (str | Path): Path supplied by the user.
        monitor_root (str | Path): Authorised root directory.

    Returns:
        (pathlib.Path, None)       — resolved canonical path if valid.
        (None, error_message_str)  — None + reason if invalid/unauthorised.
    """
    raw = str(filepath)
    if "\x00" in raw:
        return None, "File path contains invalid characters."

    try:
        resolved = Path(raw).resolve()
        root     = Path(monitor_root).resolve()
    except (ValueError, OSError) as exc:
        return None, f"Invalid file path: {exc}"

    root_str     = str(root)
    resolved_str = str(resolved)
    inside = (
        resolved_str == root_str
        or resolved_str.startswith(root_str + os.sep)
    )
    if not inside:
        return None, (
            "Access denied: file is outside the authorised monitoring directory. "
            f"Only files under '{root_str}' may be monitored."
        )

    if not resolved.is_file():
        return None, f"File not found or is not a regular file: {resolved}"

    return resolved, None


# ---------------------------------------------------------------------------
# compute_hash
# ---------------------------------------------------------------------------
def compute_hash(filepath):
    """
    Compute the SHA-256 hash of a file (8 KB chunked read).

    Returns:
        str  — 64-char lowercase hex digest on success.
        None — if the file cannot be read.
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (FileNotFoundError, PermissionError, OSError):
        return None


# ---------------------------------------------------------------------------
# add_file
# ---------------------------------------------------------------------------
def add_file(filepath):
    """
    Add a file to the FileGuard watchlist.

    Steps:
      1. validate_path() — security gate.
      2. Duplicate check.
      3. compute_hash() — capture baseline.
      4. Write MonitoredFile + EventLog records.

    Returns: (True, success_msg) | (False, error_msg)
    """
    from flask import current_app
    from app import db
    from app.models import MonitoredFile, EventLog

    monitor_root = current_app.config.get("MONITOR_ROOT")
    resolved, error = validate_path(filepath, monitor_root)
    if error:
        return False, error

    canonical = str(resolved)

    existing = MonitoredFile.query.filter_by(filepath=canonical).first()
    if existing:
        return False, f"File is already being monitored: {canonical}"

    baseline_hash = compute_hash(canonical)
    if baseline_hash is None:
        return False, f"Could not read file: {canonical}"

    db.session.add(MonitoredFile(
        filepath=canonical,
        filename=resolved.name,
        baseline_hash=baseline_hash,
        current_hash=baseline_hash,
        status="OK",
    ))
    db.session.add(EventLog(
        filepath=canonical,
        event_type="ADDED",
        old_hash=None,
        new_hash=baseline_hash,
    ))
    db.session.commit()
    return True, f"Now monitoring: {canonical}"


# ---------------------------------------------------------------------------
# scan_all_files
# ---------------------------------------------------------------------------
def scan_all_files(app):
    """
    Scan every monitored file and detect integrity changes.

    Called by the APScheduler background thread AND by /api/scan-now.

    For every monitored file:
      - Re-validate the stored path against MONITOR_ROOT.
      - Compute the current SHA-256 hash.
      - Compare against the baseline_hash.
      - Write EventLog, SecurityAlert and FileHistory records as needed.
      - Duplicate alert prevention: skip creating a new SecurityAlert if an
        unresolved (is_read=False) alert already exists for the same incident.

    Also updates AppSetting("last_scan_time") after every successful scan.
    """
    from app import db
    from app.models import MonitoredFile, EventLog, AppSetting

    with app.app_context():
        monitor_root = app.config.get("MONITOR_ROOT")
        files = MonitoredFile.query.all()

        for monitored in files:
            now = _utcnow()

            # Re-validate on every scan (catches reconfigured MONITOR_ROOT or
            # symlink targets that now escape the authorised directory).
            _, auth_error = validate_path(monitored.filepath, monitor_root)
            if auth_error:
                if monitored.status != "DELETED":
                    db.session.add(EventLog(
                        filepath=monitored.filepath,
                        event_type="DELETED",
                        old_hash=monitored.current_hash,
                        new_hash=None,
                    ))
                    _ensure_alert(db, monitored.filepath, monitored.filename,
                                  "DELETED", monitored.current_hash, None)
                    _add_history(db, monitored.filepath, monitored.filename,
                                 "DELETED", monitored.current_hash, None)
                monitored.status = "DELETED"
                monitored.current_hash = None
                monitored.last_checked = now
                continue

            current_hash = compute_hash(monitored.filepath)

            if current_hash is None:
                # File is gone from disk
                if monitored.status != "DELETED":
                    db.session.add(EventLog(
                        filepath=monitored.filepath,
                        event_type="DELETED",
                        old_hash=monitored.current_hash,
                        new_hash=None,
                    ))
                    _ensure_alert(db, monitored.filepath, monitored.filename,
                                  "DELETED", monitored.current_hash, None)
                    _add_history(db, monitored.filepath, monitored.filename,
                                 "DELETED", monitored.current_hash, None)
                monitored.status = "DELETED"
                monitored.current_hash = None
                monitored.last_checked = now

            else:
                # Capture the hash from the PREVIOUS scan before overwriting it.
                # This is the value we compare against to detect new content changes.
                prev_hash = monitored.current_hash
                monitored.current_hash = current_hash
                monitored.last_checked = now

                if current_hash != monitored.baseline_hash:
                    # Determine whether this is a new incident or the same one.
                    #
                    # A new incident occurs when the file's actual content has
                    # changed since the last scan (hash B → hash C), regardless of
                    # whether the previous alert was read or unread.  We compare
                    # current_hash against prev_hash (captured before this loop
                    # updated monitored.current_hash).
                    #
                    # Duplicate-alert scenario (same incident, suppress):
                    #   last_scan: hash B   current: hash B   → no new alert
                    #
                    # New-incident scenario (create alert + history):
                    #   last_scan: hash A   current: hash B   → status transition
                    #   last_scan: hash B   current: hash C   → content changed again
                    is_new_incident = (
                        monitored.status != "MODIFIED"   # status transition
                        or current_hash != prev_hash     # content changed again
                    )
                    # force=True when content changed again (B→C): always create
                    # the alert/history even if an older unread alert exists.
                    force_new = (monitored.status == "MODIFIED" and current_hash != prev_hash)
                    if is_new_incident:
                        db.session.add(EventLog(
                            filepath=monitored.filepath,
                            event_type="MODIFIED",
                            old_hash=monitored.baseline_hash,
                            new_hash=current_hash,
                        ))
                        _ensure_alert(db, monitored.filepath, monitored.filename,
                                      "MODIFIED", monitored.baseline_hash, current_hash,
                                      force=force_new)
                        _add_history(db, monitored.filepath, monitored.filename,
                                     "MODIFIED", monitored.baseline_hash, current_hash)
                    monitored.status = "MODIFIED"
                else:
                    if monitored.status != "OK":
                        db.session.add(EventLog(
                            filepath=monitored.filepath,
                            event_type="RESTORED",
                            old_hash=monitored.baseline_hash,
                            new_hash=current_hash,
                        ))
                        _ensure_alert(db, monitored.filepath, monitored.filename,
                                      "RESTORED", monitored.baseline_hash, current_hash)
                        _add_history(db, monitored.filepath, monitored.filename,
                                     "RESTORED", monitored.baseline_hash, current_hash)
                    monitored.status = "OK"

        db.session.commit()

        # Record last scan timestamp for the Settings page
        AppSetting.set("last_scan_time", _utcnow().strftime("%Y-%m-%d %H:%M:%S"))
