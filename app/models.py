"""
app/models.py
-------------
SQLAlchemy database models for FileGuard.

Tables
------
  MonitoredFile  - Files under SHA-256 integrity monitoring.
  EventLog       - Every integrity event (add, modify, delete, etc.).
  SecurityAlert  - Persistent security alerts derived from events.
  FileHistory    - Per-file change history with investigation notes.
  AppSetting     - Key/value persistent settings store.

SCHEMA UPGRADE SAFETY
---------------------
All new tables use db.create_all() which creates tables that do not yet
exist and leaves existing tables untouched.  No existing data is ever
deleted by a schema change.  Existing fims.db files are always preserved.
"""

from datetime import datetime, timezone
from app import db


def _utcnow():
    """
    Return current UTC time as a timezone-aware datetime.

    datetime.utcnow() is deprecated in Python 3.12+.  Using
    datetime.now(timezone.utc) is the modern replacement.
    SQLAlchemy column defaults accept a callable, so we pass this function.
    """
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# MonitoredFile (unchanged from previous version)
# ---------------------------------------------------------------------------
class MonitoredFile(db.Model):
    """
    Represents a file that FileGuard is watching.

    baseline_hash  - the "trusted" hash captured when the file was first added
                     (or the last time the user clicked Re-baseline).
    current_hash   - the hash from the most recent scan.
    status         - one of: OK | MODIFIED | DELETED
    """

    __tablename__ = "monitored_file"

    id             = db.Column(db.Integer, primary_key=True)
    filepath       = db.Column(db.Text, nullable=False, unique=True)
    filename       = db.Column(db.Text, nullable=False)
    baseline_hash  = db.Column(db.Text, nullable=False)
    current_hash   = db.Column(db.Text, nullable=True)
    status         = db.Column(db.Text, nullable=False, default="OK")
    added_at       = db.Column(db.DateTime, default=_utcnow)
    last_checked   = db.Column(db.DateTime, nullable=True)

    def to_dict(self):
        return {
            "id":            self.id,
            "filepath":      self.filepath,
            "filename":      self.filename,
            "baseline_hash": self.baseline_hash,
            "current_hash":  self.current_hash,
            "status":        self.status,
            "added_at":      self.added_at.strftime("%Y-%m-%d %H:%M:%S") if self.added_at else None,
            "last_checked":  self.last_checked.strftime("%Y-%m-%d %H:%M:%S") if self.last_checked else None,
        }


# ---------------------------------------------------------------------------
# EventLog (unchanged from previous version)
# ---------------------------------------------------------------------------
class EventLog(db.Model):
    """
    Records every integrity-related event detected by the scanner.

    event_type - one of: ADDED | MODIFIED | DELETED | REBASELINED | REMOVED | RESTORED
    old_hash   - hash before the event  (None for ADDED events)
    new_hash   - hash after the event   (None for DELETED events)
    """

    __tablename__ = "event_log"

    id         = db.Column(db.Integer, primary_key=True)
    filepath   = db.Column(db.Text, nullable=False)
    event_type = db.Column(db.Text, nullable=False)
    old_hash   = db.Column(db.Text, nullable=True)
    new_hash   = db.Column(db.Text, nullable=True)
    timestamp  = db.Column(db.DateTime, default=_utcnow)

    def to_dict(self):
        return {
            "id":         self.id,
            "filepath":   self.filepath,
            "event_type": self.event_type,
            "old_hash":   self.old_hash,
            "new_hash":   self.new_hash,
            "timestamp":  self.timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.timestamp else None,
        }


# ---------------------------------------------------------------------------
# SecurityAlert  (NEW)
# ---------------------------------------------------------------------------
class SecurityAlert(db.Model):
    """
    Persistent security alerts created when scan_all_files() detects
    file integrity violations.

    SEVERITY CLASSIFICATION RULES
    ------------------------------
    CRITICAL  — File deleted from disk.  Complete loss of the monitored asset.
                Highest priority; warrants immediate investigation.

    HIGH      — File content modified; hash does not match the baseline.
                Could indicate tampering, ransomware or unauthorised changes.

    MEDIUM    — File restored to its baseline hash after a previous MODIFIED
                state.  May indicate that a tampering attempt was reverted or
                that a legitimate rollback occurred.

    LOW       — Informational only.  Currently unused; reserved for future
                use such as permission or metadata changes.

    NOTE: Severity describes the nature of the event, NOT a confirmed attack.
    Every HIGH alert should be investigated, but many will have benign
    explanations (e.g. a developer updating a configuration file).

    DUPLICATE PREVENTION
    --------------------
    The (filepath, alert_type) pair is unique for OPEN (unresolved) alerts.
    Before creating a new alert, the scanner checks whether an unresolved
    alert for the same (filepath, alert_type) already exists and skips
    creation if one does.  This prevents alert storms during repeated scans
    of the same unchanged incident.

    is_read — False until the user clicks "Mark as read" or "Mark all read".
    """

    __tablename__ = "security_alert"

    # Severity constants — import these in other modules instead of bare strings
    SEVERITY_CRITICAL = "CRITICAL"
    SEVERITY_HIGH     = "HIGH"
    SEVERITY_MEDIUM   = "MEDIUM"
    SEVERITY_LOW      = "LOW"

    # Alert type mirrors the EventLog event_type that triggered it
    TYPE_MODIFIED    = "MODIFIED"
    TYPE_DELETED     = "DELETED"
    TYPE_RESTORED    = "RESTORED"

    id          = db.Column(db.Integer, primary_key=True)
    filepath    = db.Column(db.Text, nullable=False)
    filename    = db.Column(db.Text, nullable=False)
    alert_type  = db.Column(db.Text, nullable=False)   # MODIFIED | DELETED | RESTORED
    severity    = db.Column(db.Text, nullable=False)   # CRITICAL | HIGH | MEDIUM | LOW
    message     = db.Column(db.Text, nullable=False)   # human-readable description
    old_hash    = db.Column(db.Text, nullable=True)
    new_hash    = db.Column(db.Text, nullable=True)
    is_read     = db.Column(db.Boolean, nullable=False, default=False)
    created_at  = db.Column(db.DateTime, default=_utcnow)

    def to_dict(self):
        import os
        return {
            "id":         self.id,
            "filepath":   self.filepath,
            "filename":   self.filename,
            "alert_type": self.alert_type,
            "severity":   self.severity,
            "message":    self.message,
            "old_hash":   self.old_hash,
            "new_hash":   self.new_hash,
            "is_read":    self.is_read,
            "created_at": self.created_at.strftime("%Y-%m-%d %H:%M:%S") if self.created_at else None,
        }


# ---------------------------------------------------------------------------
# FileHistory  (NEW)
# ---------------------------------------------------------------------------
class FileHistory(db.Model):
    """
    Per-file change history entry.  One row is written for every hash change
    detected by the scanner for a given file.

    classification — user-assigned label:
        "expected"     - known, authorised change
        "unexpected"   - suspicious or unauthorised change
        "unclassified" - not yet reviewed (default)

    notes — free-text investigation notes added by the user (optional).
            This field does NOT affect baseline or current hashes.

    IMPORTANT: This table records what happened; it never modifies
    MonitoredFile.baseline_hash.  Rebaselining is a separate explicit
    action the user must confirm in the UI.
    """

    __tablename__ = "file_history"

    id             = db.Column(db.Integer, primary_key=True)
    filepath       = db.Column(db.Text, nullable=False)
    filename       = db.Column(db.Text, nullable=False)
    event_type     = db.Column(db.Text, nullable=False)
    severity       = db.Column(db.Text, nullable=False)
    old_hash       = db.Column(db.Text, nullable=True)
    new_hash       = db.Column(db.Text, nullable=True)
    classification = db.Column(db.Text, nullable=False, default="unclassified")
    notes          = db.Column(db.Text, nullable=True)
    created_at     = db.Column(db.DateTime, default=_utcnow)

    def to_dict(self):
        return {
            "id":             self.id,
            "filepath":       self.filepath,
            "filename":       self.filename,
            "event_type":     self.event_type,
            "severity":       self.severity,
            "old_hash":       self.old_hash,
            "new_hash":       self.new_hash,
            "classification": self.classification,
            "notes":          self.notes,
            "created_at":     self.created_at.strftime("%Y-%m-%d %H:%M:%S") if self.created_at else None,
        }


# ---------------------------------------------------------------------------
# AppSetting  (NEW)
# ---------------------------------------------------------------------------
class AppSetting(db.Model):
    """
    Key/value store for persistent user-configurable application settings.

    Keys currently used:
      scan_interval_seconds  — integer; overrides config.py at runtime.
      browser_notifications  — "true" or "false"; user preference.
      last_scan_time         — ISO timestamp of the last completed scan.

    Safe values only.  SECRET_KEY and database credentials are never stored here.
    """

    __tablename__ = "app_setting"

    id    = db.Column(db.Integer, primary_key=True)
    key   = db.Column(db.Text, nullable=False, unique=True)
    value = db.Column(db.Text, nullable=True)

    @staticmethod
    def get(key, default=None):
        """Read a setting value by key.  Returns default if not found."""
        row = AppSetting.query.filter_by(key=key).first()
        return row.value if row else default

    @staticmethod
    def set(key, value):
        """Write a setting value.  Creates the row if it does not exist."""
        row = AppSetting.query.filter_by(key=key).first()
        if row:
            row.value = str(value)
        else:
            db.session.add(AppSetting(key=key, value=str(value)))
        db.session.commit()
