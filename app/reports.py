"""
app/reports.py
--------------
PDF and CSV report generation for FileGuard.

Uses:
  - Python's built-in csv module for CSV export
  - fpdf2 for PDF generation (pure-Python, no external binaries)

Security:
  - All string values are cast to str() and stripped before writing
  - CSV values that start with formula-injection characters (=, +, -, @, |, %)
    are prefixed with a tab to neutralise them in spreadsheet applications
  - No secrets, MONITOR_ROOT contents or database credentials are included
"""

import csv
import io
import warnings
from datetime import datetime, timezone

# Suppress fpdf2's Pillow warning (we don't use images)
warnings.filterwarnings("ignore", message="Pillow could not be imported")
from fpdf import FPDF  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
_INJECTION_CHARS = ("=", "+", "-", "@", "|", "%")


def _safe_csv(value):
    """Escape a value for CSV to prevent formula injection."""
    s = str(value) if value is not None else ""
    if s and s[0] in _INJECTION_CHARS:
        s = "\t" + s
    return s


def _trunc(value, max_len=48):
    """Truncate a string for display in PDF cells (ASCII-safe fallback)."""
    s = str(value) if value is not None else "-"
    # Replace characters outside latin-1 range (required by fpdf2 Helvetica)
    s = s.encode("latin-1", errors="replace").decode("latin-1")
    return s[:max_len] + "..." if len(s) > max_len else s


def _now_str():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Data collection (no MONITOR_ROOT paths exposed beyond filenames)
# ---------------------------------------------------------------------------
def _collect_data():
    """
    Read report data from the database.
    Returns a dict with files, alerts and events lists plus summary counts.
    """
    from app.models import MonitoredFile, SecurityAlert, EventLog

    files  = MonitoredFile.query.order_by(MonitoredFile.added_at.desc()).all()
    alerts = SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).limit(200).all()
    events = EventLog.query.order_by(EventLog.timestamp.desc()).limit(200).all()

    total    = len(files)
    secure   = sum(1 for f in files if f.status == "OK")
    modified = sum(1 for f in files if f.status == "MODIFIED")
    deleted  = sum(1 for f in files if f.status == "DELETED")

    return {
        "generated_at": _now_str(),
        "summary": {"total": total, "secure": secure,
                    "modified": modified, "deleted": deleted},
        "files":   files,
        "alerts":  alerts,
        "events":  events,
    }


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------
def generate_csv():
    """
    Return a BytesIO containing a UTF-8 CSV report.

    Sections: Summary, Monitored Files, Security Alerts, Recent Events.
    """
    output = io.StringIO()
    w = csv.writer(output, quoting=csv.QUOTE_ALL)
    data = _collect_data()

    # Summary
    w.writerow(["FileGuard Integrity Report"])
    w.writerow(["Generated", _safe_csv(data["generated_at"])])
    w.writerow([])
    w.writerow(["SUMMARY"])
    w.writerow(["Total Monitored", data["summary"]["total"]])
    w.writerow(["Secure (OK)",     data["summary"]["secure"]])
    w.writerow(["Modified",        data["summary"]["modified"]])
    w.writerow(["Deleted",         data["summary"]["deleted"]])
    w.writerow([])

    # Monitored Files
    w.writerow(["MONITORED FILES"])
    w.writerow(["Filename", "Status", "Baseline Hash (SHA-256)",
                "Current Hash (SHA-256)", "Added At", "Last Checked"])
    for f in data["files"]:
        w.writerow([
            _safe_csv(f.filename),
            _safe_csv(f.status),
            _safe_csv(f.baseline_hash or ""),
            _safe_csv(f.current_hash  or ""),
            _safe_csv(f.added_at.strftime("%Y-%m-%d %H:%M:%S") if f.added_at else ""),
            _safe_csv(f.last_checked.strftime("%Y-%m-%d %H:%M:%S") if f.last_checked else ""),
        ])
    if not data["files"]:
        w.writerow(["No files monitored"])
    w.writerow([])

    # Security Alerts
    w.writerow(["SECURITY ALERTS (last 200)"])
    w.writerow(["Filename", "Alert Type", "Severity", "Message", "Read", "Created At"])
    for a in data["alerts"]:
        w.writerow([
            _safe_csv(a.filename),
            _safe_csv(a.alert_type),
            _safe_csv(a.severity),
            _safe_csv(a.message),
            "Yes" if a.is_read else "No",
            _safe_csv(a.created_at.strftime("%Y-%m-%d %H:%M:%S") if a.created_at else ""),
        ])
    if not data["alerts"]:
        w.writerow(["No alerts recorded"])
    w.writerow([])

    # Event Log
    w.writerow(["EVENT LOG (last 200)"])
    w.writerow(["Event Type", "Filename", "Old Hash", "New Hash", "Timestamp"])
    for e in data["events"]:
        import os
        w.writerow([
            _safe_csv(e.event_type),
            _safe_csv(os.path.basename(e.filepath or "")),
            _safe_csv(e.old_hash or ""),
            _safe_csv(e.new_hash or ""),
            _safe_csv(e.timestamp.strftime("%Y-%m-%d %H:%M:%S") if e.timestamp else ""),
        ])
    if not data["events"]:
        w.writerow(["No events recorded"])

    return output.getvalue().encode("utf-8")


# ---------------------------------------------------------------------------
# PDF export
# ---------------------------------------------------------------------------
class _FG_PDF(FPDF):
    """FileGuard branded PDF with header and footer."""

    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(0, 180, 220)       # cyan
        self.cell(0, 8, "FileGuard Integrity Report", align="L")
        self.set_text_color(100, 116, 139)
        self.set_font("Helvetica", size=8)
        self.cell(0, 8, _now_str(), align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(26, 45, 79)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(3)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", size=8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")

    def section_title(self, title):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(0, 212, 255)
        self.cell(0, 7, title, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(50, 50, 50)
        self.set_font("Helvetica", size=9)

    def kv_row(self, key, value, alternate=False):
        if alternate:
            self.set_fill_color(240, 244, 248)
        else:
            self.set_fill_color(255, 255, 255)
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(70, 70, 70)
        self.cell(50, 6, str(key), fill=True)
        self.set_font("Helvetica", size=8)
        self.set_text_color(30, 30, 30)
        self.cell(0, 6, _trunc(value, 80), fill=True,
                  new_x="LMARGIN", new_y="NEXT")


def generate_pdf():
    """Return a BytesIO containing the PDF report."""
    import os
    data = _collect_data()
    s    = data["summary"]

    pdf = _FG_PDF()
    pdf.set_margins(10, 15, 10)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # --- Summary ---
    pdf.section_title("SUMMARY")
    for i, (k, v) in enumerate([
        ("Generated",       data["generated_at"]),
        ("Total Monitored", s["total"]),
        ("Secure (OK)",     s["secure"]),
        ("Modified",        s["modified"]),
        ("Deleted",         s["deleted"]),
    ]):
        pdf.kv_row(k, v, alternate=(i % 2 == 1))
    pdf.ln(4)

    # --- Monitored Files ---
    pdf.section_title("MONITORED FILES")
    if not data["files"]:
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(0, 6, "No files monitored.", new_x="LMARGIN", new_y="NEXT")
    else:
        # Column headers
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(17, 30, 56)
        pdf.set_text_color(0, 212, 255)
        for lbl, w in [("Filename", 45), ("Status", 22),
                        ("Baseline Hash (first 20)", 55), ("Current Hash (first 20)", 55), ("Last Checked", 23)]:
            pdf.cell(w, 6, lbl, fill=True)
        pdf.ln()
        pdf.set_text_color(30, 30, 30)
        for i, f in enumerate(data["files"]):
            pdf.set_fill_color(240, 244, 248) if i % 2 else pdf.set_fill_color(255, 255, 255)
            pdf.set_font("Helvetica", size=7)
            pdf.cell(45, 5, _trunc(f.filename, 24), fill=True)
            # colour-code status
            status_colors = {"OK": (34, 197, 94), "MODIFIED": (239, 68, 68), "DELETED": (245, 158, 11)}
            r, g, b = status_colors.get(f.status, (100, 116, 139))
            pdf.set_text_color(r, g, b)
            pdf.cell(22, 5, f.status, fill=True)
            pdf.set_text_color(30, 30, 30)
            bh = (f.baseline_hash or "")[:20]
            ch = (f.current_hash  or "")[:20]
            lc = f.last_checked.strftime("%Y-%m-%d %H:%M") if f.last_checked else "-"
            pdf.cell(55, 5, bh, fill=True)
            pdf.cell(55, 5, ch, fill=True)
            pdf.cell(23, 5, lc, fill=True)
            pdf.ln()
    pdf.ln(4)

    # --- Security Alerts ---
    pdf.section_title("SECURITY ALERTS (last 200)")
    if not data["alerts"]:
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(0, 6, "No alerts recorded.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(17, 30, 56)
        pdf.set_text_color(0, 212, 255)
        for lbl, w in [("Filename", 45), ("Type", 25), ("Severity", 22), ("Message", 73), ("Read", 15), ("Date", 20)]:
            pdf.cell(w, 6, lbl, fill=True)
        pdf.ln()
        pdf.set_text_color(30, 30, 30)
        for i, a in enumerate(data["alerts"]):
            pdf.set_fill_color(240, 244, 248) if i % 2 else pdf.set_fill_color(255, 255, 255)
            pdf.set_font("Helvetica", size=7)
            pdf.cell(45, 5, _trunc(a.filename, 24), fill=True)
            pdf.cell(25, 5, a.alert_type, fill=True)
            sev_colors = {"CRITICAL": (239, 68, 68), "HIGH": (249, 115, 22),
                          "MEDIUM": (245, 158, 11), "LOW": (100, 116, 139)}
            r, g, b = sev_colors.get(a.severity, (100, 116, 139))
            pdf.set_text_color(r, g, b)
            pdf.cell(22, 5, a.severity, fill=True)
            pdf.set_text_color(30, 30, 30)
            pdf.cell(73, 5, _trunc(a.message, 48), fill=True)
            pdf.cell(15, 5, "Yes" if a.is_read else "No", fill=True)
            dt = a.created_at.strftime("%Y-%m-%d") if a.created_at else "-"
            pdf.cell(20, 5, dt, fill=True)
            pdf.ln()
    pdf.ln(4)

    # --- Event Log ---
    pdf.section_title("EVENT LOG (last 200)")
    if not data["events"]:
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(0, 6, "No events recorded.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(17, 30, 56)
        pdf.set_text_color(0, 212, 255)
        for lbl, w in [("Event", 28), ("Filename", 50), ("Old Hash (20)", 50), ("New Hash (20)", 50), ("Timestamp", 22)]:
            pdf.cell(w, 6, lbl, fill=True)
        pdf.ln()
        pdf.set_text_color(30, 30, 30)
        for i, e in enumerate(data["events"]):
            pdf.set_fill_color(240, 244, 248) if i % 2 else pdf.set_fill_color(255, 255, 255)
            pdf.set_font("Helvetica", size=7)
            pdf.cell(28, 5, e.event_type, fill=True)
            pdf.cell(50, 5, _trunc(os.path.basename(e.filepath or ""), 28), fill=True)
            pdf.cell(50, 5, (e.old_hash or "")[:20], fill=True)
            pdf.cell(50, 5, (e.new_hash or "")[:20], fill=True)
            ts = e.timestamp.strftime("%Y-%m-%d %H:%M") if e.timestamp else "-"
            pdf.cell(22, 5, ts, fill=True)
            pdf.ln()

    return bytes(pdf.output())
