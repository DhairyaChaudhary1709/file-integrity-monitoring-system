"""
app/monitor/scheduler.py
------------------------
Background APScheduler management for FileGuard.

DESIGN
------
The scheduler instance is attached to the Flask app object as
app._fg_scheduler so that:
  - run.py can call start_scheduler(app) once at startup.
  - The Settings API can call reschedule(app, new_interval) to change the
    scan interval at runtime without creating a duplicate scheduler.
  - Tests can shut down the scheduler cleanly via app._fg_scheduler.shutdown().

DUPLICATE PREVENTION
--------------------
start_scheduler() is idempotent: if app._fg_scheduler already exists and is
running, it returns the existing instance without starting a second scheduler.
"""

from apscheduler.schedulers.background import BackgroundScheduler
from app.monitor.scanner import scan_all_files


def start_scheduler(app):
    """
    Create and start the background scan scheduler, or return the existing one.

    Attaches the scheduler to app._fg_scheduler.

    Args:
        app: Flask application instance.

    Returns:
        BackgroundScheduler: The running scheduler instance.
    """
    # Return existing scheduler if already running (idempotency guard)
    existing = getattr(app, "_fg_scheduler", None)
    if existing and existing.running:
        return existing

    interval = app.config.get("SCAN_INTERVAL_SECONDS", 30)

    scheduler = BackgroundScheduler()
    scheduler.add_job(
        func=scan_all_files,
        args=[app],
        trigger="interval",
        seconds=interval,
        id="file_scan_job",
        replace_existing=True,
    )
    scheduler.start()
    app._fg_scheduler = scheduler
    print(f"[Scheduler] Auto-scan every {interval} seconds.")
    return scheduler


def reschedule(app, new_interval_seconds):
    """
    Change the scan interval on the running scheduler without restarting it.

    If the scheduler is not running, this is a no-op (the new interval will
    take effect when start_scheduler() is next called).

    Args:
        app:                  Flask application instance.
        new_interval_seconds: Positive integer, seconds between scans.
                              Clamped to [5, 3600] by the caller (Settings API).
    """
    scheduler = getattr(app, "_fg_scheduler", None)
    if scheduler and scheduler.running:
        scheduler.reschedule_job(
            "file_scan_job",
            trigger="interval",
            seconds=new_interval_seconds,
        )
        print(f"[Scheduler] Rescheduled to every {new_interval_seconds} seconds.")


def get_scheduler_status(app):
    """
    Return a dict describing the current scheduler state.

    Returns:
        {
          "running":       bool,
          "interval":      int   (seconds),
          "next_run_time": str | None  (UTC timestamp or None)
        }
    """
    scheduler = getattr(app, "_fg_scheduler", None)
    if not scheduler or not scheduler.running:
        return {"running": False, "interval": None, "next_run_time": None}

    job = scheduler.get_job("file_scan_job")
    next_run = None
    if job and job.next_run_time:
        next_run = job.next_run_time.strftime("%Y-%m-%d %H:%M:%S")

    # Read the actual trigger interval
    interval = None
    if job and hasattr(job, "trigger") and hasattr(job.trigger, "interval"):
        interval = int(job.trigger.interval.total_seconds())

    return {
        "running":       True,
        "interval":      interval,
        "next_run_time": next_run,
    }
