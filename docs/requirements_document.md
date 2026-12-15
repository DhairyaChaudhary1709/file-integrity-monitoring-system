# Requirements Document
## File Integrity Monitoring System (FIMS)

**Project Title:** File Integrity Monitoring System  
**Course:** B.Tech – Cybersecurity (2nd Year)  
**Technology Stack:** Python, Flask, SQLite, HTML, CSS, JavaScript

---

## 1. Introduction

### 1.1 Purpose
The File Integrity Monitoring System (FIMS) detects unauthorized or accidental modifications to files
by continuously comparing their current SHA-256 hash against a trusted baseline stored in a database.
This is a core concept in cybersecurity and is used in real-world tools like Tripwire and AIDE.

### 1.2 Scope
- Monitor a predefined set of local files chosen by the user.
- Detect changes (modified, deleted, or new files).
- Display alerts via a web dashboard.
- Log all events with timestamps to a SQLite database.

---

## 2. Functional Requirements

| ID   | Requirement                                                                 |
|------|-----------------------------------------------------------------------------|
| FR1  | The system shall allow users to add files to the monitoring watchlist.      |
| FR2  | The system shall compute and store the SHA-256 hash of each added file.     |
| FR3  | The system shall scan all monitored files at a configurable interval.       |
| FR4  | The system shall detect and log MODIFIED, DELETED, and NEW file events.     |
| FR5  | The system shall display a real-time dashboard showing file status.         |
| FR6  | The system shall show a full event log with timestamps.                     |
| FR7  | The system shall allow users to remove files from the watchlist.            |
| FR8  | The system shall allow users to re-baseline a file (accept current state).  |

---

## 3. Non-Functional Requirements

| ID    | Requirement                                                                 |
|-------|-----------------------------------------------------------------------------|
| NFR1  | The web interface shall be accessible from a standard browser.              |
| NFR2  | The system shall be runnable on Windows and Linux without modification.     |
| NFR3  | Scan results shall appear within 5 seconds of an actual file change.       |
| NFR4  | The codebase shall be modular, with each component in a separate file.      |
| NFR5  | All database operations shall use parameterized queries (no SQL injection). |
| NFR6  | The system shall not require elevated (admin) privileges to run.            |

---

## 4. System Actors

- **User / Student:** Interacts with the web dashboard to add/remove files and view alerts.
- **Background Scheduler:** Runs automatic scans at a fixed interval (default: every 30 seconds).

---

## 5. Constraints

- Only files accessible to the running user's OS account can be monitored.
- The monitored file paths must be absolute paths on the local machine.
- This project is intended for educational use on a local network only.
