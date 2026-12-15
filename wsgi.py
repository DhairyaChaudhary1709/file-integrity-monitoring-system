"""
wsgi.py
-------
Production WSGI entry point for Gunicorn (Render deployment).

Start command (single worker keeps exactly one background scheduler):

    gunicorn --workers 1 --bind 0.0.0.0:$PORT wsgi:app

Local usage is unchanged: keep using `python run.py`.
"""

from app import create_app, db
from app.monitor.scheduler import start_scheduler

app = create_app()

with app.app_context():
    db.create_all()

    # In cloud demo mode, seed the bundled sample files so the dashboard
    # has content on a freshly booted (ephemeral) instance.
    if app.config.get("DEMO_MODE"):
        from app.models import MonitoredFile
        from app.monitor.scanner import add_file
        import os
        root = app.config.get("MONITOR_ROOT")
        if not MonitoredFile.query.first():
            for name in sorted(os.listdir(root)):
                path = os.path.join(root, name)
                if os.path.isfile(path):
                    add_file(path)

# One worker = one scheduler; the idempotent guard also protects against
# accidental multi-start inside a single process.
start_scheduler(app)
