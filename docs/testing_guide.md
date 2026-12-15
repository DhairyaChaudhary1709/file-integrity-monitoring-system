# Testing Guide
## File Integrity Monitoring System (FIMS)

This guide covers manual demonstration steps, independent SHA-256 verification,
and automated test execution. It is intended for a college demo session or viva.

---

## Part 1 — Setup

### 1.1 Start the application

```powershell
# From the project root with venv active
python run.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Part 2 — Manual Demonstration Walkthrough

Work through these steps in order. Each step has an expected result you can
verify independently.

### Step 1: Add a file to the watchlist

1. In the dashboard, paste the **absolute path** to the demo file:
   ```
   C:\Users\YourName\path-to-project\monitored_files\sample1.txt
   ```
2. Click **Add**.

**Expected:** The file appears in the table with:
- Status badge: **OK** (green)
- Baseline Hash: a 64-character hex string
- Current Hash: identical to baseline
- Last Checked: *Not scanned yet*

---

### Step 2: Verify the SHA-256 hash independently

Open **Windows PowerShell** (separate from the app) and run:

```powershell
Get-FileHash "C:\Users\YourName\path-to-project\monitored_files\sample1.txt" -Algorithm SHA256
```

**Expected:** The hash in the PowerShell output exactly matches the
**Baseline Hash** shown in the FIMS dashboard (case-insensitive — PowerShell
outputs uppercase, FIMS stores lowercase).

> **Why this works:** SHA-256 is a deterministic function. Any tool computing
> SHA-256 on the same bytes produces the same 64-character digest. This proves
> FIMS is not making up hashes.

---

### Step 3: Scan an unchanged file

Click **Scan Now** on the dashboard.

**Expected:**
- Status remains **OK**
- Last Checked updates to the current time
- No events appear in the Event Log except the original ADDED event

---

### Step 4: Simulate file tampering

1. Open `monitored_files/sample1.txt` in Notepad (or any text editor).
2. Add a new line at the end: `** TAMPERED **`
3. Save the file.
4. Click **Scan Now**.

**Expected:**
- Status changes to **MODIFIED** (row turns red)
- Current Hash is different from Baseline Hash

---

### Step 5: Verify the hash change independently

```powershell
Get-FileHash "C:\Users\YourName\path-to-project\monitored_files\sample1.txt" -Algorithm SHA256
```

**Expected:** The hash now matches the **Current Hash** in FIMS (the modified
value), and is different from the **Baseline Hash** (the original value).

This demonstrates the **avalanche effect**: a small content change (one added
line) produces a completely different 64-character hash.

---

### Step 6: View the Event Log

Navigate to the **Event Logs** page (top navigation bar).

**Expected:**
- An **ADDED** event from when the file was first registered
- A **MODIFIED** event with:
  - Old Hash = the original baseline
  - New Hash = the tampered hash
  - Timestamp = when Scan Now was clicked

---

### Step 7: Re-baseline the file

If the modification was intentional (you want to accept the new content):

1. On the Dashboard, click the **⟳ (Re-baseline)** button for the file.
2. Click **OK** in the confirmation dialog.

**Expected:**
- Status returns to **OK** (green)
- Baseline Hash is updated to match the current content
- A **REBASELINED** event appears in the Event Log

---

### Step 8: Simulate file deletion

1. Add `monitored_files/sample2.txt` to the watchlist (Step 1 for sample2).
2. Move `sample2.txt` to the Recycle Bin (do not permanently delete).
3. Click **Scan Now**.

**Expected:**
- Status changes to **DELETED** (row turns yellow/amber)
- A **DELETED** event appears in the Event Log

4. Restore `sample2.txt` from the Recycle Bin.
5. Click **Scan Now** again.

**Expected:** Status returns to **OK** and a **RESTORED** event is logged.

---

### Step 9: Test the security boundary (directory traversal demo)

1. In the Add File input, type a path outside the authorized directory:
   ```
   C:\Windows\System32\drivers\etc\hosts
   ```
2. Click **Add**.

**Expected:** The API returns an error:
```
Access denied: file is outside the authorised monitoring directory.
Only files under '...\monitored_files' may be monitored.
```

The file is **not** added to the watchlist. This demonstrates that FIMS
enforces its security boundary regardless of whether the target file exists.

---

### Step 10: Test automatic background scanning

1. Add `monitored_files/sample1.txt` back to the watchlist (after removing it).
2. Open `sample1.txt` in a text editor and add a line.
3. Save the file.
4. **Do NOT click Scan Now** — wait 30 seconds.

**Expected:** After 30 seconds, the dashboard auto-refreshes and shows the
status as **MODIFIED** — detected automatically by the background scheduler.

> You can reduce the wait time by setting `FIMS_SCAN_INTERVAL=5` in your `.env`
> file and restarting the app.

---

## Part 3 — Independent SHA-256 Verification

You can verify any hash FIMS records using standard tools.

### Windows PowerShell

```powershell
# Verify a specific file
Get-FileHash "C:\path\to\your\file.txt" -Algorithm SHA256

# Compare with FIMS output (convert to lowercase for comparison)
(Get-FileHash "C:\path\to\your\file.txt" -Algorithm SHA256).Hash.ToLower()
```

### Python (one-liner)

```python
python -c "import hashlib; print(hashlib.sha256(open('C:\\path\\to\\file.txt','rb').read()).hexdigest())"
```

### Why the hashes must match

FIMS uses Python's `hashlib.sha256()` with chunked binary reading — the same
algorithm as Get-FileHash. Any two programs implementing SHA-256 correctly will
produce the same 64-character hex digest for the same file bytes. A mismatch
would indicate either file corruption or tampering.

---

## Part 4 — Automated Test Suite

### Run all tests

```powershell
# From the project root with venv active
python -m pytest tests/ -v
```

### Run with coverage report

```powershell
python -m pytest tests/ -v --cov=app --cov-report=term-missing
```

### Run a specific test file

```powershell
python -m pytest tests/test_security.py -v     # security tests
python -m pytest tests/test_advanced.py -v     # scheduler + persistence
python -m pytest tests/test_scanner.py -v      # original SHA-256 unit tests
```

### Expected results

```
tests/test_advanced.py        4 passed
tests/test_integration.py    89 passed
tests/test_scanner.py         7 passed
tests/test_security.py       36 passed, 2 skipped  (symlink tests, Windows only)
─────────────────────────────────────────────────
TOTAL                       136 passed, 2 skipped, 0 failed
Coverage: 91%
```

### What the 2 skipped tests cover

The two skipped tests verify symlink escape prevention (a symlink inside
MONITOR_ROOT pointing to a file outside). Creating symlinks on Windows
requires elevated (Administrator) privileges not available in a standard
user session. These tests pass on Linux and macOS and are marked
`@pytest.mark.skipif(sys.platform == "win32", ...)`.

---

## Part 5 — Key Concepts for Viva Questions

**Q: What is SHA-256?**  
SHA-256 (Secure Hash Algorithm 256-bit) is a one-way cryptographic hash
function that produces a fixed 64-character hexadecimal output for any input.
It is deterministic (same input → same output) but practically irreversible.

**Q: What is the avalanche effect?**  
A single-bit change in the input produces a completely different hash output.
Demonstrate this by adding one character to sample1.txt and showing the hash
change in FIMS and Get-FileHash.

**Q: What is a baseline hash?**  
The hash captured when a file is first added to the watchlist. It represents
the trusted, known-good state. All future scans compare against this value.

**Q: What is directory traversal?**  
An attack where an input like `../../etc/passwd` tries to access files outside
the intended directory. FIMS prevents this by using `pathlib.Path.resolve()` to
get the real canonical path and then checking it falls under MONITOR_ROOT.

**Q: Why use pathlib.resolve() instead of os.path.abspath()?**  
`os.path.abspath()` does string manipulation only — it collapses `..` but does
not follow symlinks. `pathlib.resolve()` calls the OS to follow all symlinks
and junctions, returning the real on-disk location. This prevents symlink
escape attacks where a link inside the authorized directory points elsewhere.

**Q: Why is the SECRET_KEY loaded from .env instead of hardcoded?**  
Hardcoded secrets are visible to anyone who reads the source code (including
GitHub). The `.env` file is listed in `.gitignore` and never committed. This
follows the 12-factor app security principle: store secrets in the environment.
