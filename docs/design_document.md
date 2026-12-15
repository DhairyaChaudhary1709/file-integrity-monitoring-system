# Design Document
## File Integrity Monitoring System (FIMS)

---

## 1. Architecture Overview

The system follows a simple **3-tier architecture**:

```
[ Browser (HTML/CSS/JS) ]
          |
          | HTTP (Flask Routes)
          |
[ Flask Web Server (Python) ]
          |
          | SQLAlchemy ORM
          |
[ SQLite Database ]
```

A background thread (APScheduler) runs independently of web requests and performs periodic scans.

---

## 2. Folder Structure

```
College Project/
├── run.py                   # Entry point – starts Flask + scheduler
├── config.py                # App configuration (scan interval, DB path, etc.)
├── requirements.txt         # Python dependencies
│
├── app/
│   ├── __init__.py          # Flask app factory
│   ├── models.py            # SQLAlchemy database models
│   │
│   ├── monitor/
│   │   ├── __init__.py
│   │   └── scanner.py       # SHA-256 hashing and file scan logic
│   │
│   ├── utils/
│   │   ├── __init__.py
│   │   └── helpers.py       # Reusable utility functions
│   │
│   ├── database/
│   │   └── __init__.py
│   │
│   ├── routes.py            # All Flask URL routes (API + page routes)
│   │
│   ├── templates/
│   │   ├── base.html        # Base layout template
│   │   ├── dashboard.html   # Main dashboard page
│   │   └── logs.html        # Event log page
│   │
│   └── static/
│       ├── css/
│       │   └── style.css    # Custom styles
│       └── js/
│           └── main.js      # Dashboard auto-refresh and UI logic
│
├── monitored_files/         # Sample files to test monitoring
│   ├── sample1.txt
│   └── sample2.txt
│
├── docs/
│   ├── requirements_document.md
│   └── design_document.md
│
└── tests/
    └── test_scanner.py      # Unit tests for the scanner module
```

---

## 3. Database Design

### Table: `monitored_file`

| Column        | Type     | Description                                 |
|---------------|----------|---------------------------------------------|
| id            | INTEGER  | Primary key (auto-increment)                |
| filepath      | TEXT     | Absolute path to the monitored file        |
| filename      | TEXT     | Base name of the file                       |
| baseline_hash | TEXT     | SHA-256 hash captured when file was added  |
| current_hash  | TEXT     | Hash from the most recent scan              |
| status        | TEXT     | OK / MODIFIED / DELETED / NEW               |
| added_at      | DATETIME | When the file was added to the watchlist    |
| last_checked  | DATETIME | Timestamp of the most recent scan           |

### Table: `event_log`

| Column      | Type     | Description                                      |
|-------------|----------|--------------------------------------------------|
| id          | INTEGER  | Primary key (auto-increment)                     |
| filepath    | TEXT     | Path of the file that triggered the event        |
| event_type  | TEXT     | ADDED / MODIFIED / DELETED / REBASELINED / OK    |
| old_hash    | TEXT     | Hash before the event (null for ADDED)           |
| new_hash    | TEXT     | Hash after the event (null for DELETED)          |
| timestamp   | DATETIME | When the event was recorded                      |

---

## 4. Core Module: scanner.py

**`compute_hash(filepath)`**  
Reads a file in 8 KB chunks and computes its SHA-256 digest. Chunked reading prevents memory issues with large files.

**`scan_all_files()`**  
Iterates over every record in `monitored_file`, recomputes the hash, compares with `baseline_hash`, and writes results to `event_log`.

**`add_file_to_watchlist(filepath)`**  
Validates the path, computes the initial hash, saves a new `MonitoredFile` record, and logs an ADDED event.

---

## 5. Routes Design

| Method | URL                      | Purpose                              |
|--------|--------------------------|--------------------------------------|
| GET    | /                        | Redirect to dashboard                |
| GET    | /dashboard               | Render dashboard page                |
| GET    | /logs                    | Render event log page                |
| POST   | /api/add-file            | Add a file to the watchlist          |
| POST   | /api/remove-file/\<id\>  | Remove a file from the watchlist     |
| POST   | /api/rebaseline/\<id\>   | Accept current hash as new baseline  |
| POST   | /api/scan-now            | Trigger an immediate manual scan     |
| GET    | /api/status              | JSON: list of all monitored files    |
| GET    | /api/logs                | JSON: recent event log entries       |

---

## 6. Security Considerations

- All database writes use SQLAlchemy ORM (parameterized under the hood) to prevent SQL injection.
- File paths are validated to exist before being added.
- The app runs in debug=False mode by default.
- The app binds to `127.0.0.1` only (localhost), not exposed to the network.
