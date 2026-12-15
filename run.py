"""
run.py
------
Entry point for the FIMS application.

Usage:
    python run.py

This script:
  1. Creates the Flask app via the app factory.
  2. Sets up the background file-scan scheduler.
  3. Starts the Flask development server on http://127.0.0.1:5000
"""

from app import create_app, db
from app.monitor.scheduler import start_scheduler

# Create the Flask application using the factory function in app/__init__.py
app = create_app()

if __name__ == "__main__":
    with app.app_context():
        # Create all database tables if they don't exist yet
        db.create_all()
        print("[FIMS] Database tables ready.")

        # Start the background scheduler that runs scans automatically
        start_scheduler(app)
        print("[FIMS] Background scanner started.")

    print("[FIMS] Server running at http://127.0.0.1:5000")
    # debug=False and use_reloader=False keeps APScheduler from starting twice
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
