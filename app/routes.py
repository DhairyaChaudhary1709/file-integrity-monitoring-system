"""
app/routes.py
-------------
All Flask URL routes for FileGuard.

PAGE ROUTES
  GET  /                      -> redirect to /dashboard
  GET  /dashboard             -> live stats and charts
  GET  /files                 -> file management
  GET  /logs                  -> event audit log
  GET  /alerts                -> security alert center     (NEW)
  GET  /settings              -> monitoring settings       (NEW)

API ROUTES — existing
  GET  /api/status            -> list monitored files
  GET  /api/logs              -> last 100 event log entries
  GET  /api/config            -> safe config (monitor_root, scan_interval)
  POST /api/add-file          -> register a file
  POST /api/remove-file/<id>  -> stop monitoring a file
  POST /api/rebaseline/<id>   -> accept current hash as new baseline
  POST /api/scan-now          -> trigger immediate scan

API ROUTES — new
  GET  /api/alerts            -> list alerts (filterable)
  POST /api/alerts/<id>/read  -> mark one alert as read
  POST /api/alerts/read-all   -> mark all alerts as read
  GET  /api/alerts/unread-count -> badge count for topbar
  GET  /api/file-history/<id> -> change history for one monitored file
  POST /api/file-history/<id>/note -> save investigation note + classification
  GET  /api/settings          -> read current settings
  POST /api/settings          -> update scan interval and browser notification pref
"""

import os
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, current_app, session

from app import db
from app.models import MonitoredFile, EventLog, SecurityAlert, FileHistory, AppSetting
from app.monitor.scanner import add_file, scan_all_files

main = Blueprint("main", __name__)


# ===========================================================================
# Health check (public in every mode) and demo-mode authentication routes
# ===========================================================================

@main.route("/healthz")
def healthz():
    """Liveness probe for platform health checks."""
    return jsonify({"status": "ok"}), 200


@main.route("/login", methods=["GET", "POST"])
def login():
    """
    Demo-mode login page.

    Credentials come from the FIMS_DEMO_USER / FIMS_DEMO_PASSWORD environment
    variables (see config.py). The POST is CSRF-protected like every other
    state-changing request.
    """
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if (
            username == current_app.config.get("DEMO_USER")
            and password == current_app.config.get("DEMO_PASSWORD")
        ):
            session.clear()
            session["demo_authenticated"] = True
            return redirect(url_for("main.dashboard"))
        error = "Invalid credentials."
    return render_template("login.html", error=error), (
        401 if error else 200
    )


@main.route("/logout", methods=["POST"])
def logout():
    """End the demo session."""
    session.clear()
    return redirect(url_for("main.login"))


# ===========================================================================
# Page routes
# ===========================================================================

@main.route("/")
def index():
    return redirect(url_for("main.dashboard"))


@main.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@main.route("/files")
def files():
    return render_template("files.html")


@main.route("/logs")
def logs():
    return render_template("logs.html")


@main.route("/alerts")
def alerts():
    """Render the Security Alert Center page."""
    return render_template("alerts.html")


@main.route("/settings")
def settings():
    """Render the Monitoring Settings page."""
    return render_template("settings.html")


# ===========================================================================
# Existing API routes (unchanged behaviour)
# ===========================================================================

@main.route("/api/status")
def api_status():
    """Return JSON list of all monitored files and their current status."""
    result = MonitoredFile.query.order_by(MonitoredFile.added_at.desc()).all()
    return jsonify([f.to_dict() for f in result])


@main.route("/api/logs")
def api_logs():
    """Return the 100 most recent event log entries."""
    entries = (
        EventLog.query
        .order_by(EventLog.timestamp.desc())
        .limit(100)
        .all()
    )
    return jsonify([e.to_dict() for e in entries])


@main.route("/api/add-file", methods=["POST"])
def api_add_file():
    """Add a file to the monitoring watchlist."""
    data = request.get_json()
    if not data or "filepath" not in data:
        return jsonify({"success": False, "message": "Missing 'filepath' in request body."}), 400
    filepath = data["filepath"].strip()
    if not filepath:
        return jsonify({"success": False, "message": "Filepath cannot be empty."}), 400
    success, message = add_file(filepath)
    return jsonify({"success": success, "message": message}), (200 if success else 400)


@main.route("/api/remove-file/<int:file_id>", methods=["POST"])
def api_remove_file(file_id):
    """Remove a file from the watchlist (does NOT delete the file from disk)."""
    monitored = db.session.get(MonitoredFile, file_id)
    if not monitored:
        return jsonify({"success": False, "message": "File record not found."}), 404
    db.session.add(EventLog(
        filepath=monitored.filepath,
        event_type="REMOVED",
        old_hash=monitored.current_hash,
        new_hash=None,
    ))
    db.session.delete(monitored)
    db.session.commit()
    return jsonify({"success": True, "message": f"Removed: {monitored.filename}"}), 200


@main.route("/api/rebaseline/<int:file_id>", methods=["POST"])
def api_rebaseline(file_id):
    """Accept the file's current state as the new trusted baseline."""
    from app.monitor.scanner import compute_hash, validate_path

    monitored = db.session.get(MonitoredFile, file_id)
    if not monitored:
        return jsonify({"success": False, "message": "File record not found."}), 404

    monitor_root = current_app.config.get("MONITOR_ROOT")
    _, auth_error = validate_path(monitored.filepath, monitor_root)
    if auth_error:
        return jsonify({"success": False, "message": auth_error}), 400

    new_hash = compute_hash(monitored.filepath)
    if new_hash is None:
        return jsonify({"success": False, "message": "File is not readable or no longer exists."}), 400

    db.session.add(EventLog(
        filepath=monitored.filepath,
        event_type="REBASELINED",
        old_hash=monitored.baseline_hash,
        new_hash=new_hash,
    ))
    monitored.baseline_hash = new_hash
    monitored.current_hash  = new_hash
    monitored.status        = "OK"
    db.session.commit()
    return jsonify({"success": True, "message": f"Re-baselined: {monitored.filename}"}), 200


@main.route("/api/scan-now", methods=["POST"])
def api_scan_now():
    """Trigger an immediate file scan."""
    scan_all_files(current_app._get_current_object())
    return jsonify({"success": True, "message": "Scan complete."}), 200


@main.route("/api/config")
def api_config():
    """
    Return safe, non-sensitive configuration for the UI.
    SECRET_KEY, DATABASE_URL and all other sensitive settings are excluded.
    """
    demo = bool(current_app.config.get("DEMO_MODE"))
    return jsonify({
        "monitor_root":  "bundled demo samples (monitored_files/)" if demo
                         else current_app.config.get("MONITOR_ROOT", ""),
        "scan_interval": current_app.config.get("SCAN_INTERVAL_SECONDS", 30),
    })


# ===========================================================================
# Alert API routes (new)
# ===========================================================================

@main.route("/api/alerts")
def api_alerts():
    """
    Return alerts, optionally filtered.

    Query params:
      severity  — CRITICAL | HIGH | MEDIUM | LOW
      is_read   — true | false
      limit     — integer (default 100)
    """
    q = SecurityAlert.query

    severity = request.args.get("severity", "").upper()
    if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        q = q.filter_by(severity=severity)

    is_read_param = request.args.get("is_read", "")
    if is_read_param == "true":
        q = q.filter_by(is_read=True)
    elif is_read_param == "false":
        q = q.filter_by(is_read=False)

    try:
        limit = int(request.args.get("limit", 100))
        limit = max(1, min(limit, 500))
    except (ValueError, TypeError):
        limit = 100

    entries = q.order_by(SecurityAlert.created_at.desc()).limit(limit).all()
    return jsonify([a.to_dict() for a in entries])


@main.route("/api/alerts/unread-count")
def api_alerts_unread_count():
    """Return the count of unread alerts for the topbar badge."""
    count = SecurityAlert.query.filter_by(is_read=False).count()
    return jsonify({"unread": count})


@main.route("/api/alerts/<int:alert_id>/read", methods=["POST"])
def api_alert_mark_read(alert_id):
    """Mark a single alert as read."""
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({"success": False, "message": "Alert not found."}), 404
    alert.is_read = True
    db.session.commit()
    return jsonify({"success": True})


@main.route("/api/alerts/read-all", methods=["POST"])
def api_alerts_read_all():
    """Mark all unread alerts as read."""
    SecurityAlert.query.filter_by(is_read=False).update({"is_read": True})
    db.session.commit()
    return jsonify({"success": True})


# ===========================================================================
# File history API routes (new)
# ===========================================================================

@main.route("/api/file-history/<int:file_id>")
def api_file_history(file_id):
    """
    Return the change history for a monitored file.

    Args:
        file_id: Primary key of the MonitoredFile record.
    """
    monitored = db.session.get(MonitoredFile, file_id)
    if not monitored:
        return jsonify({"success": False, "message": "File record not found."}), 404

    history = (
        FileHistory.query
        .filter_by(filepath=monitored.filepath)
        .order_by(FileHistory.created_at.desc())
        .limit(50)
        .all()
    )
    return jsonify({
        "file":    monitored.to_dict(),
        "history": [h.to_dict() for h in history],
    })


@main.route("/api/file-history/<int:history_id>/note", methods=["POST"])
def api_file_history_note(history_id):
    """
    Save investigation note and classification for a FileHistory entry.

    Expects JSON body:
      { "classification": "expected|unexpected|unclassified", "notes": "..." }

    Classification does NOT modify baseline_hash or current_hash.
    """
    data = request.get_json()
    if not data:
        return jsonify({"success": False, "message": "Missing request body."}), 400

    entry = db.session.get(FileHistory, history_id)
    if not entry:
        return jsonify({"success": False, "message": "History entry not found."}), 404

    classification = data.get("classification", "").lower()
    if classification not in ("expected", "unexpected", "unclassified"):
        return jsonify({"success": False, "message": "Invalid classification value."}), 400

    # notes is optional free text; truncate to 1000 chars for safety
    notes = str(data.get("notes", "") or "")[:1000]

    entry.classification = classification
    entry.notes = notes if notes else None
    db.session.commit()
    return jsonify({"success": True, "entry": entry.to_dict()})


# ===========================================================================
# Settings API routes (new)
# ===========================================================================

_SCAN_INTERVAL_MIN = 5      # seconds
_SCAN_INTERVAL_MAX = 3600   # seconds (1 hour)


@main.route("/api/settings")
def api_settings_get():
    """
    Return current settings including live scheduler status.

    Never exposes SECRET_KEY, DATABASE_URL or any sensitive value.
    """
    from app.monitor.scheduler import get_scheduler_status

    scan_interval = int(
        AppSetting.get("scan_interval_seconds")
        or current_app.config.get("SCAN_INTERVAL_SECONDS", 30)
    )
    browser_notif = AppSetting.get("browser_notifications", "false")
    last_scan     = AppSetting.get("last_scan_time", None)
    sched_status  = get_scheduler_status(current_app._get_current_object())

    return jsonify({
        "scan_interval":          scan_interval,
        "scan_interval_min":      _SCAN_INTERVAL_MIN,
        "scan_interval_max":      _SCAN_INTERVAL_MAX,
        "browser_notifications":  browser_notif == "true",
        "last_scan_time":         last_scan,
        "scheduler_running":      sched_status["running"],
        "next_run_time":          sched_status["next_run_time"],
        "monitor_root":           "bundled demo samples (monitored_files/)"
                                  if bool(current_app.config.get("DEMO_MODE"))
                                  else current_app.config.get("MONITOR_ROOT", ""),
    })


@main.route("/api/settings", methods=["POST"])
def api_settings_post():
    """
    Update scan interval and/or browser notification preference.

    Expects JSON body (all fields optional):
      {
        "scan_interval":         integer (seconds, 5–3600),
        "browser_notifications": bool
      }

    scan_interval change is applied to the live scheduler immediately
    without restarting it or creating a duplicate instance.
    """
    from app.monitor.scheduler import reschedule

    data = request.get_json()
    if not data:
        return jsonify({"success": False, "message": "Missing request body."}), 400

    changes = []

    # --- scan_interval ---
    if "scan_interval" in data:
        try:
            new_interval = int(data["scan_interval"])
        except (ValueError, TypeError):
            return jsonify({"success": False, "message": "scan_interval must be an integer."}), 400

        if not (_SCAN_INTERVAL_MIN <= new_interval <= _SCAN_INTERVAL_MAX):
            return jsonify({
                "success": False,
                "message": f"scan_interval must be between {_SCAN_INTERVAL_MIN} and {_SCAN_INTERVAL_MAX} seconds.",
            }), 400

        AppSetting.set("scan_interval_seconds", new_interval)
        reschedule(current_app._get_current_object(), new_interval)
        changes.append(f"Scan interval set to {new_interval}s")

    # --- browser_notifications ---
    if "browser_notifications" in data:
        val = bool(data["browser_notifications"])
        AppSetting.set("browser_notifications", "true" if val else "false")
        changes.append(f"Browser notifications {'enabled' if val else 'disabled'}")

    if not changes:
        return jsonify({"success": False, "message": "No recognised settings in request body."}), 400

    return jsonify({"success": True, "message": "; ".join(changes)})


# ===========================================================================
# Reports page and export routes
# ===========================================================================

@main.route("/reports")
def reports():
    """Render the Reports page."""
    return render_template("reports.html")


@main.route("/api/reports/csv")
def api_reports_csv():
    """Generate and stream a CSV integrity report."""
    from app.reports import generate_csv
    csv_bytes = generate_csv()
    from flask import Response
    ts = __import__("datetime").datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=fileguard_report_{ts}.csv"},
    )


@main.route("/api/reports/pdf")
def api_reports_pdf():
    """Generate and stream a PDF integrity report."""
    from app.reports import generate_pdf
    pdf_bytes = generate_pdf()
    from flask import Response
    ts = __import__("datetime").datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=fileguard_report_{ts}.pdf"},
    )
