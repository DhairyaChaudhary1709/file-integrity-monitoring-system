# Implementation Tasks
## File Integrity Monitoring System (FIMS)

Each task below is a self-contained step you can complete and verify before moving to the next.

---

## Phase 1 — Project Setup

### Task 1.1 – Set up the Python environment
- [ ] Install Python 3.10 or later from https://python.org
- [ ] Open a terminal in the project root folder
- [ ] Create a virtual environment: `python -m venv venv`
- [ ] Activate it:
  - Windows: `venv\Scripts\activate`
  - Linux/Mac: `source venv/bin/activate`
- [ ] Install dependencies: `pip install -r requirements-dev.txt`
- **Verify:** `pip list` shows Flask, Flask-SQLAlchemy, APScheduler and pytest.

### Task 1.2 – Configure environment variables
- [ ] Copy the template: `copy .env.example .env`
- [ ] Generate a strong SECRET_KEY: `python -c "import secrets; print(secrets.token_hex(32))"`
- [ ] Paste it into `.env` as `SECRET_KEY=<generated-value>`
- [ ] Optionally set `FIMS_MONITOR_ROOT` to a custom directory path
- **Verify:** `.env` file exists and is NOT committed to Git.

### Task 1.3 – Run the app for the first time
- [ ] With the venv active, run: `python run.py`
- [ ] Open `http://127.0.0.1:5000` in a browser.
- **Verify:** The dashboard loads. The terminal shows "[FIMS] Database tables ready."

---

## Phase 2 — Authorized Monitoring Directory

### Task 2.1 – Understand MONITOR_ROOT
- [ ] Read `config.py` and locate the `MONITOR_ROOT` setting.
- [ ] Read `app/monitor/scanner.py` and understand `validate_path()`.
- **Verify:** You can explain why `Path.resolve()` is used instead of `os.path.abspath()`.

### Task 2.2 – Test the security boundary
- [ ] In the dashboard, try to add a file outside the authorized directory:
  `C:\Windows\System32\drivers\etc\hosts`
- **Verify:** The API returns "Access denied: file is outside the authorised monitoring directory."

### Task 2.3 – Add a demo file within the authorized root
- [ ] In the dashboard, paste the absolute path to `monitored_files/sample1.txt`.
- [ ] Click **Add**.
- **Verify:** The file appears in the table with status **OK** and a 64-char baseline hash.

---

## Phase 3 — Core Functionality

### Task 3.1 – Verify SHA-256 baseline independently
- [ ] In Windows PowerShell, run:
  ```powershell
  (Get-FileHash "C:\path\to\monitored_files\sample1.txt" -Algorithm SHA256).Hash.ToLower()
  ```
- **Verify:** The output matches the Baseline Hash shown in the FIMS dashboard exactly.

### Task 3.2 – Manual scan of unchanged file
- [ ] Click **Scan Now** on the dashboard.
- **Verify:** Status remains **OK**; `last_checked` timestamp updates.

### Task 3.3 – Simulate file tampering
- [ ] Open `monitored_files/sample1.txt` in Notepad, add `** TAMPERED **`, save.
- [ ] Click **Scan Now**.
- **Verify:** Status changes to **MODIFIED** (row turns red). Current hash differs from baseline.

### Task 3.4 – Verify the modified hash independently
- [ ] Re-run Get-FileHash on sample1.txt.
- **Verify:** The new hash matches the Current Hash in FIMS.

### Task 3.5 – Check the event log
- [ ] Navigate to the **Event Logs** page.
- **Verify:** A `MODIFIED` event appears with correct old and new hashes and a timestamp.

### Task 3.6 – Re-baseline a file
- [ ] Click the **⟳** button for the modified file. Confirm the dialog.
- **Verify:** Status returns to **OK**; a `REBASELINED` event appears in the logs.

### Task 3.7 – Simulate file deletion
- [ ] Add `monitored_files/sample2.txt` to the watchlist.
- [ ] Move `sample2.txt` to the Recycle Bin.
- [ ] Click **Scan Now**.
- **Verify:** Status changes to **DELETED** (row turns yellow).
- [ ] Restore `sample2.txt` from the Recycle Bin and scan again.
- **Verify:** Status returns to **OK** and a `RESTORED` event is logged.

### Task 3.8 – Remove a file from the watchlist
- [ ] Click the **🗑** button for any file.
- **Verify:** The file disappears from the table; a `REMOVED` event is logged.

---

## Phase 4 — Automatic Scanning

### Task 4.1 – Verify background scheduler
- [ ] Keep the app running. Modify `monitored_files/sample1.txt`.
- [ ] Wait 30 seconds (default scan interval).
- **Verify:** Status changes to **MODIFIED** without clicking Scan Now.

### Task 4.2 – Speed up for demo
- [ ] In `.env`, set `FIMS_SCAN_INTERVAL=5`. Restart the app.
- **Verify:** Changes are detected within 5 seconds.

---

## Phase 5 — Automated Testing

### Task 5.1 – Run the full test suite
- [ ] With the venv active, run: `python -m pytest tests/ -v`
- **Verify:** 136 tests pass, 2 skipped (Windows symlink — expected), 0 failed.

### Task 5.2 – Run with coverage
- [ ] Run: `python -m pytest tests/ --cov=app --cov-report=term-missing`
- **Verify:** Total coverage ≥ 91%.

### Task 5.3 – Understand what is tested
Review the test files and be able to explain:
- `test_scanner.py` — 7 unit tests for `compute_hash()` correctness
- `test_integration.py` — 89 tests covering every API endpoint and state transition
- `test_security.py` — 36 tests (2 skipped) covering path validation, traversal blocking, and secret key handling
- `test_advanced.py` — 4 tests for database persistence across app instances and real scheduler detection

---

## Phase 6 — Documentation and Submission

### Task 6.1 – Review all documents
- [ ] `docs/requirements_document.md` — what the system must do
- [ ] `docs/design_document.md` — architecture and database schema
- [ ] `docs/testing_guide.md` — manual demo steps and SHA-256 verification

### Task 6.2 – Prepare your demo script
Follow the steps in `docs/testing_guide.md` Parts 2 and 3 for the full walkthrough.

Be ready to explain at the viva:
1. What SHA-256 is and why hashes change when file content changes (avalanche effect).
2. What MONITOR_ROOT is and how it prevents directory traversal.
3. Why `pathlib.resolve()` is used instead of `os.path.abspath()`.
4. Why the SECRET_KEY is loaded from `.env` instead of hardcoded.
5. How the background scheduler works and why it is not started during most tests.

### Task 6.3 – Optional extensions (for extra marks)
- Email alerts on `MODIFIED` or `DELETED` events (Python `smtplib`)
- Directory watcher that monitors all files in a folder automatically
- CSV export of the event log
- Login authentication with Flask-Login
