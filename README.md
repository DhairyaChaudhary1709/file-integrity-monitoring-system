# 🛡️ FileGuard — File Integrity Monitoring System

[![CI](https://github.com/Devgupta20/file-integrity-monitoring-system/actions/workflows/ci.yml/badge.svg)](https://github.com/Devgupta20/file-integrity-monitoring-system/actions/workflows/ci.yml)

A professional cybersecurity dashboard built for B.Tech 2nd Year.  
FileGuard uses **SHA-256 hashing** to detect unauthorized changes to local files and displays real-time alerts through a dark-themed cybersecurity dashboard.

> **Core concept:** Every file has a unique SHA-256 fingerprint. If even one byte changes, the fingerprint changes — making tampering impossible to hide.

---

## 📸 Dashboard Features

| Feature | Description |
|---|---|
| **Dark Navy UI** | Professional cybersecurity theme with cyan accent colours |
| **Collapsible Sidebar** | Persistent navigation including Alerts and Settings links |
| **Stat Cards** | Live counts for Total, Secure, Modified, Deleted files and Integrity % |
| **Integrity Score** | Percentage of files with matching hashes, with animated progress bar |
| **Donut Chart** | Real-time file status distribution via Chart.js |
| **Activity Chart** | Event type counts from the last 100 log entries |
| **Recent Events** | Inline list of the 6 most recent integrity events |
| **System Status** | Topbar indicator that pulses red when alerts are present |
| **Unread Alert Badge** | Sidebar alert counter updated every 15 seconds |
| **Auto Refresh** | Dashboard and files table refresh automatically every 10–15 seconds |
| **Toast Notifications** | Non-blocking success/error/warning messages for all actions |

## 🚨 Security Alert Center

| Feature | Description |
|---|---|
| **Persistent Alerts** | Alerts are stored in the database and survive app restarts |
| **Severity Levels** | CRITICAL (deleted), HIGH (modified), MEDIUM (restored) — clearly documented |
| **Duplicate Prevention** | Only one unread alert per active incident — no alert storms |
| **Read / Unread** | Mark individual or all alerts as read |
| **Severity Filter** | Filter alerts by CRITICAL / HIGH / MEDIUM / LOW |
| **Search** | Live search by filename or path |
| **Alert Detail Modal** | Full filepath, hash comparison, timestamp and severity |
| **Activity Timeline** | Chronological view of the last 20 alert events |
| **Browser Notifications** | Optional — requires explicit user permission |

## 📋 File Change History

| Feature | Description |
|---|---|
| **Per-file History** | Every hash change is recorded with event type and severity |
| **Classification** | Label each change as expected / unexpected / unclassified |
| **Investigation Notes** | Free-text notes per change entry (up to 1000 chars) |
| **Baseline Safety** | Classification never modifies `baseline_hash` or `current_hash` |

## ⚙️ Monitoring Settings

| Feature | Description |
|---|---|
| **Scan Interval** | Configurable 5–3600 seconds; applied to live scheduler immediately |
| **Scheduler Status** | Live running/stopped indicator with next-scan time |
| **Last Scan Time** | Timestamp of the most recently completed scan |
| **Browser Notifications** | Toggle with explicit permission request |
| **Monitor Root Display** | Shows the current authorized directory |

## 📂 File Management

| Feature | Description |
|---|---|
| **Add File** | Modal form with MONITOR_ROOT display and Enter-key support |
| **Search + Filter** | Live search by name/path and status dropdown filter |
| **File Details Modal** | Full SHA-256 hash display with one-click copy button |
| **Re-baseline** | Confirmation dialog to accept new content as trusted baseline |
| **Remove** | Confirmation dialog — removes monitoring only, never deletes disk file |
| **Safe XSS Prevention** | All filenames and paths inserted via `textContent`, never `innerHTML` |

## 📋 Event Logs

| Feature | Description |
|---|---|
| **Search** | Filter events by filename or path |
| **Event Type Filter** | Dropdown for ADDED / MODIFIED / DELETED / RESTORED / REBASELINED / REMOVED |
| **Colour-coded Badges** | Each event type has a distinct colour |
| **Hash Comparison** | Old and new hash columns (truncated, full value in title attribute) |
| **Responsive Table** | Scrolls horizontally on mobile |

---

## 🗂️ Project Structure

```
College Project/
├── run.py                        # Entry point — start the app here
├── config.py                     # All configuration (reads from .env)
├── requirements.txt              # Production dependencies
├── requirements-dev.txt          # Development + testing dependencies
├── .env.example                  # Template for your .env secrets file
│
├── app/
│   ├── __init__.py               # Flask app factory
│   ├── models.py                 # Database models (MonitoredFile, EventLog)
│   ├── routes.py                 # All URL routes (pages + JSON API)
│   │
│   ├── monitor/
│   │   ├── scanner.py            # validate_path(), SHA-256 hashing, scan logic
│   │   └── scheduler.py          # APScheduler background thread
│   │
│   ├── utils/
│   │   └── helpers.py            # Shared utility functions
│   │
│   ├── database/                 # SQLite database created here at runtime
│   │
│   ├── templates/
│   │   ├── base.html             # Dark sidebar layout, topbar, toast container
│   │   ├── dashboard.html        # Stat cards, charts, recent events, quick-add
│   │   ├── files.html            # File table, search/filter, modals
│   │   └── logs.html             # Event log table with search and type filter
│   │
│   └── static/
│       ├── css/style.css         # FileGuard dark theme (CSS custom properties)
│       ├── js/main.js            # All dashboard JS (no external runtime deps)
│       └── vendor/               # Offline copies of third-party assets
│           ├── bootstrap.min.css
│           ├── bootstrap.bundle.min.js
│           ├── bootstrap-icons.min.css
│           ├── chart.umd.min.js
│           ├── fonts/            # Bootstrap Icons webfonts
│           └── LICENSES.txt      # MIT license notices for bundled libraries
│
├── monitored_files/              # Default MONITOR_ROOT — safe demo files
│   ├── sample1.txt
│   └── sample2.txt
│
├── tests/
│   ├── conftest.py               # Shared fixtures: app, client, authorized_file
│   ├── test_scanner.py           # SHA-256 unit tests (7 tests)
│   ├── test_integration.py       # Integration tests (99 tests, 16 classes)
│   ├── test_security.py          # Security tests (36 tests, 2 skipped on Windows)
│   └── test_advanced.py          # DB persistence + live scheduler tests (4 tests)
│
└── docs/
    ├── requirements_document.md  # Functional and non-functional requirements
    ├── design_document.md        # Architecture, DB schema, route table
    ├── implementation_tasks.md   # Step-by-step build and demo checklist
    └── testing_guide.md          # Manual testing and SHA-256 verification guide
```

---

## ⚙️ Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.10+, Flask 3.0 |
| Database | SQLite via Flask-SQLAlchemy |
| Background jobs | APScheduler 3.10 |
| Frontend | HTML5, CSS3 custom properties, vanilla JS (Fetch API) |
| Charts | Chart.js 4.4 (bundled offline) |
| UI components | Bootstrap 5.3 + Bootstrap Icons 1.11 (bundled offline) |
| Hashing | Python `hashlib` — SHA-256 |
| Path security | Python `pathlib` — `Path.resolve()` for canonical path comparison |
| Testing | pytest 8.2, pytest-cov |

---

## 🤖 Continuous Integration

GitHub Actions runs on every push and pull request:
- **Python 3.12** on `ubuntu-latest`
- Installs `requirements.txt` and `requirements-dev.txt`
- Runs `pip check` (dependency consistency)
- Runs `pytest -q` (full test suite)
- Pip dependency cache enabled for faster runs

---

## 🚀 Installation and Setup

### 1. Prerequisites

- Python 3.10 or later — [python.org](https://www.python.org/downloads/)
- Git — [git-scm.com](https://git-scm.com/)

### 2. Clone the repository

```bash
git clone https://github.com/Devgupta20/file-integrity-monitoring-system.git
cd "file-integrity-monitoring-system"
```

### 3. Create and activate a virtual environment

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux / macOS
python3 -m venv venv
source venv/bin/activate
```

### 4. Install dependencies

```bash
# Development + testing (recommended)
pip install -r requirements-dev.txt

# Production only
pip install -r requirements.txt
```

### 5. Configure environment variables

```bash
# Windows
copy .env.example .env

# Linux / macOS
cp .env.example .env
```

Open `.env` and set your values:

```ini
SECRET_KEY=your-long-random-secret-key-here
FIMS_SCAN_INTERVAL=30
FIMS_DEBUG=false

# Optional: restrict monitoring to a specific directory
# FIMS_MONITOR_ROOT=C:\Users\YourName\Documents\files_to_monitor
```

> Generate a strong key: `python -c "import secrets; print(secrets.token_hex(32))"`

---

## ▶️ Running the Application

```bash
python run.py
```

Open **http://127.0.0.1:5000** in your browser.

The app creates `app/database/fims.db` automatically on first run and binds
to `127.0.0.1` only — it is not reachable from other machines.

### Pages

| URL | Description |
|---|---|
| `/dashboard` | Live stats, charts, recent events, quick-add file |
| `/files` | Full file management — search, filter, details, rebaseline, remove |
| `/logs` | Event audit trail with search and type filter |
| `/alerts` | Security alert center — severity filters, read/unread, timeline |
| `/settings` | Scan interval, scheduler status, browser notification preferences |
| `/reports` | Download PDF or CSV integrity report |

---

## 🔒 Authorized Monitoring Directory (MONITOR_ROOT)

FileGuard restricts monitoring to a single authorized directory tree.

**Default:** `monitored_files/` inside the project folder.  
**Override:** Set `FIMS_MONITOR_ROOT` in `.env`.

```ini
FIMS_MONITOR_ROOT=C:\Users\YourName\Documents\secured_files
```

Attempting to register a file outside this directory returns:
```json
{ "success": false, "message": "Access denied: file is outside the authorised monitoring directory." }
```

**What this prevents:**
- Directory traversal (`../../windows/system32/...`)
- Symlink and Windows junction escapes
- Monitoring of OS system files or any path the user did not explicitly authorize

---

## 🧪 Running the Tests

```bash
# Full suite — verbose
python -m pytest tests/ -v

# With coverage
python -m pytest tests/ -v --cov=app --cov-report=term-missing
```

**Verified results (feature/advanced-monitoring branch):**

```
tests/test_advanced.py               4 passed   (DB persistence + live scheduler)
tests/test_advanced_monitoring.py   50 passed   (alerts, history, settings, scheduler)
tests/test_integration.py           99 passed   (16 classes — includes /files and /api/config)
tests/test_scanner.py                7 passed   (SHA-256 unit tests)
tests/test_security.py              33 passed, 2 skipped
                             ─────────────────────────
TOTAL                       193 passed, 2 skipped, 0 failed
```

The 2 skipped tests require symlink creation privileges unavailable on standard Windows.

---

## 🔌 API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | List all monitored files and their status |
| `GET` | `/api/logs` | List the 100 most recent events |
| `GET` | `/api/config` | Safe config: `monitor_root` and `scan_interval` only |
| `GET` | `/api/alerts` | List alerts — filterable by severity and read status |
| `GET` | `/api/alerts/unread-count` | Unread alert count for topbar badge |
| `POST` | `/api/alerts/<id>/read` | Mark one alert as read |
| `POST` | `/api/alerts/read-all` | Mark all alerts as read |
| `GET` | `/api/file-history/<id>` | Change history for one monitored file |
| `POST` | `/api/file-history/<id>/note` | Save classification and investigation note |
| `GET` | `/api/settings` | Read current settings and scheduler status |
| `POST` | `/api/settings` | Update scan interval or browser notification preference |
| `POST` | `/api/add-file` | Add a file `{"filepath": "…"}` (must be inside MONITOR_ROOT) |
| `POST` | `/api/remove-file/<id>` | Remove a file from monitoring (does not delete disk file) |
| `POST` | `/api/rebaseline/<id>` | Accept current hash as new trusted baseline |
| `POST` | `/api/scan-now` | Trigger an immediate scan |

---

## 🔐 Security Notes

| Protection | Implementation |
|---|---|
| **Authorized root enforcement** | `validate_path()` in `scanner.py` — `pathlib.resolve()` before prefix check |
| **Directory traversal blocked** | `resolve()` collapses `../../..` sequences before authorisation |
| **Symlink escape blocked** | `resolve()` follows symlinks to their real target before checking |
| **XSS prevention** | All untrusted strings rendered via `textContent`, never `innerHTML` |
| **SECRET_KEY** | Never in source code — read from `.env` via `os.environ` |
| **API config safety** | `/api/config` exposes only `monitor_root` and `scan_interval` |
| **SQL injection** | SQLAlchemy ORM (parameterized queries) throughout |
| **Localhost only** | App binds to `127.0.0.1` — not network-accessible |

---

## 📚 Cybersecurity Concepts Demonstrated

| Concept | Implementation |
|---|---|
| **SHA-256 hashing** | `compute_hash()` in `scanner.py` |
| **Tamper detection** | Baseline vs. current hash comparison in `scan_all_files()` |
| **Avalanche effect** | One-byte change produces completely different 64-char hash |
| **Audit trail / non-repudiation** | Every event written to `event_log` with timestamp |
| **Principle of least privilege** | Localhost binding, no admin rights, MONITOR_ROOT restriction |
| **Secure configuration** | Secrets in environment variables, not source code |
| **Input validation & path canonicalization** | `validate_path()` before any disk I/O |
| **XSS prevention** | DOM `textContent` API throughout the JavaScript |

---

## 🗺️ Roadmap (Optional Extensions)

- [x] PDF and CSV report export (`/reports`)
- [x] Secure free-tier cloud deployment (Render, Gunicorn, demo auth + CSRF)
- [ ] Email alerts on `MODIFIED` or `DELETED` events (`smtplib`)
- [ ] Directory watcher — monitor all files in a folder automatically
- [ ] CSV export for the event log
- [ ] User authentication with Flask-Login
- [ ] Docker container for easy deployment

---

## 🚀 Render Deployment (free tier)

The app ships with a Gunicorn-based production entry point (`wsgi.py`) and a
`render.yaml` blueprint, so it can be deployed free on Render without changing
local behaviour.

**Local startup stays the same:** `python run.py` (Flask dev server on
127.0.0.1:5000, scheduler started once, dashboard unchanged).

### Build / start commands (Render)

- Build: `pip install -r requirements.txt`
- Start: `gunicorn --workers 1 --bind 0.0.0.0:$PORT wsgi:app`

The single worker keeps exactly one APScheduler instance, and the scheduler's
idempotency guard blocks duplicates inside the process. Bind address and port
come from Render's `PORT`; debug mode is always off.

### Required environment variables (Render dashboard)

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Session signing key (use Render's *Generate* button) |
| `FIMS_DEMO_MODE=true` | Enables secure cloud demo mode |
| `FIMS_DEMO_USER` | Login username for the demo |
| `FIMS_DEMO_PASSWORD` | Login password — demo mode stays off unless this is set |

Optional: `FIMS_SCAN_INTERVAL` (seconds between scans).

### Secure cloud demo mode

With `FIMS_DEMO_MODE=true` (and a password set) the app additionally:

- Requires session login for every page and API route (`/login`, `/logout`);
  unauthenticated API calls get `401`.
- Enforces CSRF tokens on all state-changing requests (header `X-CSRF-Token`,
  form field `csrf_token`); the UI sends them automatically.
- Pins `MONITOR_ROOT` to the bundled `monitored_files/` samples, ignoring any
  `FIMS_MONITOR_ROOT` override, so only the shipped sample files can be
  monitored and arbitrary filesystem paths are unreachable.
- Hides absolute server paths (the config/settings APIs return a label
  instead of the container path) and never exposes secrets.
- Disables debug mode and marks session cookies HTTPS-only.

Without these variables the app behaves exactly as the local version.

### Ephemeral cloud storage (documented limitation)

Render's free tier has an ephemeral filesystem: the SQLite database
(`app/database/fims.db`) and any changes to the bundled sample files are reset
whenever the service restarts or redeploys. Logs, alerts and the watchlist are
rebuilt on boot — demo sample files are re-registered automatically — so the
deployment is a live demo, not persistent storage. Locally, SQLite remains a
normal durable file. For a persistent cloud database, point `DATABASE_URL` at
a hosted SQLAlchemy-compatible database.

---
## 📄 License

This project is for educational purposes.  
Third-party libraries bundled in `app/static/vendor/` are MIT licensed — see `app/static/vendor/LICENSES.txt`.

---

*B.Tech Cybersecurity — 2nd Year College Project*
