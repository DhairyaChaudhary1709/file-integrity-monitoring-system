/*
  main.js — FileGuard Cybersecurity Dashboard
  =============================================
  Client-side logic for the FileGuard UI.

  SAFETY RULES
  ------------
  - ALL user-supplied strings (file paths, hashes, filenames) are inserted
    into the DOM using textContent or setAttr helpers — never innerHTML with
    raw data.  The escHtml() function is used only for HTML attribute values
    when absolutely necessary.
  - API data is treated as untrusted.  No eval(), no innerHTML with data.
  - Charts use only numeric counts derived from the API, never raw strings.

  MODULE STRUCTURE
  ----------------
  1.  State and constants
  2.  Sidebar / layout
  3.  Toast notifications
  4.  API helpers
  5.  Dashboard page
  6.  Files page
  7.  Logs page
  8.  Shared utilities
*/


/* ============================================================
   1. State
   ============================================================ */
let _allFiles     = [];   // cached /api/status result
let _allLogs      = [];   // cached /api/logs result
let _monitorRoot  = "";   // from /api/config
let _donutChart   = null; // Chart.js instances
let _activityChart = null;
let _pendingAction = null; // { type, id } for confirm dialog
let _refreshTimer  = null;


/* ============================================================
   CSRF support for cloud demo mode
   ------------------------------------------------------------
   In demo mode the server requires an X-CSRF-Token header matching
   the session token published in the <meta name="csrf-token"> tag.
   We wrap window.fetch once so every POST (including the raw fetch
   calls in the page modules) carries the header automatically.
   ============================================================ */
(function installCsrfFetchWrapper() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (!meta) return;                       // local mode: nothing to do
  const token = meta.getAttribute("content");
  const nativeFetch = window.fetch.bind(window);
  window.fetch = function (url, options) {
    options = Object.assign({}, options || {});
    const method = (options.method || "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      options.headers = Object.assign({}, options.headers || {}, {
        "X-CSRF-Token": token,
      });
    }
    return nativeFetch(url, options);
  };
})();



/* ============================================================
   2. Sidebar / layout
   ============================================================ */
document.addEventListener("DOMContentLoaded", () => {
  // Sidebar collapse toggle (desktop)
  const sidebar   = document.getElementById("sidebar");
  const toggleBtn = document.getElementById("sidebarToggleBtn");
  if (sidebar && toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      sidebar.classList.toggle("collapsed");
      localStorage.setItem("fg_sidebar_collapsed", sidebar.classList.contains("collapsed"));
    });
    // Restore previous state
    if (localStorage.getItem("fg_sidebar_collapsed") === "true") {
      sidebar.classList.add("collapsed");
    }
  }

  // Mobile menu
  const mobileBtn  = document.getElementById("mobileMenuBtn");
  const backdrop   = document.getElementById("sidebarBackdrop");
  if (mobileBtn && backdrop) {
    mobileBtn.addEventListener("click", () => {
      sidebar.classList.add("mobile-open");
      backdrop.classList.add("visible");
    });
    backdrop.addEventListener("click", () => {
      sidebar.classList.remove("mobile-open");
      backdrop.classList.remove("visible");
    });
  }

  // Page-specific init
  const page = document.body.dataset.page || detectPage();
  if (page === "dashboard") initDashboard();
  if (page === "files")     initFiles();
  if (page === "logs")      initLogs();
});

function detectPage() {
  if (document.getElementById("donutChart"))   return "dashboard";
  if (document.getElementById("filesTable"))   return "files";
  if (document.getElementById("logsTable"))    return "logs";
  return "";
}


/* ============================================================
   3. Toast notifications
   ============================================================ */
function showToast(type, title, message, duration = 4000) {
  /*
    type: "success" | "error" | "warning" | "info"
    Safe: title and message are set via textContent only.
  */
  const icons = {
    success: "bi-check-circle-fill",
    error:   "bi-x-circle-fill",
    warning: "bi-exclamation-triangle-fill",
    info:    "bi-info-circle-fill",
  };

  const container = document.getElementById("toastContainer");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = `fg-toast toast-${type}`;

  const icon = document.createElement("i");
  icon.className = `bi ${icons[type] || icons.info} toast-icon`;

  const body = document.createElement("div");
  body.className = "toast-body";

  const titleEl = document.createElement("div");
  titleEl.className = "toast-title";
  titleEl.textContent = title;         // safe: textContent

  const msgEl = document.createElement("div");
  msgEl.className = "toast-msg";
  msgEl.textContent = message;         // safe: textContent

  body.appendChild(titleEl);
  body.appendChild(msgEl);
  toast.appendChild(icon);
  toast.appendChild(body);
  container.appendChild(toast);

  setTimeout(() => {
    toast.classList.add("toast-out");
    setTimeout(() => toast.remove(), 300);
  }, duration);
}


/* ============================================================
   4. API helpers
   ============================================================ */
async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.message || `HTTP ${res.status}`);
  }
  return res.json();
}

async function loadConfig() {
  try {
    const cfg = await apiFetch("/api/config");
    _monitorRoot = cfg.monitor_root || "";
    // Update all MONITOR_ROOT display elements safely
    document.querySelectorAll("#monitorRootDisplay, #addModalRoot").forEach(el => {
      el.textContent = _monitorRoot || "—";
    });
  } catch (_) { /* non-critical */ }
}

async function loadStatus() {
  _allFiles = await apiFetch("/api/status");
  return _allFiles;
}

async function loadLogs() {
  _allLogs = await apiFetch("/api/logs");
  return _allLogs;
}

/* Update topbar last-scan chip and status dot */
function updateTopbar(files) {
  const modified = files.filter(f => f.status === "MODIFIED").length;
  const deleted  = files.filter(f => f.status === "DELETED").length;
  const alerts   = modified + deleted;

  const dot  = document.getElementById("statusDot");
  const text = document.getElementById("statusText");
  if (dot && text) {
    if (alerts > 0) {
      dot.className  = "status-dot alert";
      text.textContent = `${alerts} Alert${alerts > 1 ? "s" : ""}`;
    } else {
      dot.className  = "status-dot";
      text.textContent = files.length > 0 ? "All Secure" : "Active";
    }
  }

  // Last scan time: take the most recent last_checked across all files
  const times = files
    .map(f => f.last_checked)
    .filter(Boolean)
    .sort()
    .reverse();
  const lastScanEl = document.getElementById("lastScanText");
  if (lastScanEl) {
    lastScanEl.textContent = times.length > 0 ? times[0] : "Not scanned yet";
  }
}


/* ============================================================
   5. Dashboard page
   ============================================================ */
function initDashboard() {
  loadConfig();
  refreshDashboard();
  _refreshTimer = setInterval(refreshDashboard, 10000);
}

async function refreshDashboard() {
  try {
    const [files, logs] = await Promise.all([loadStatus(), loadLogs()]);
    renderStatCards(files);
    renderDonutChart(files);
    renderActivityChart(logs);
    renderRecentEvents(logs);
    updateTopbar(files);
  } catch (err) {
    console.error("Dashboard refresh failed:", err);
  }
}

/* --- Stat cards --- */
function renderStatCards(files) {
  const total    = files.length;
  const ok       = files.filter(f => f.status === "OK").length;
  const modified = files.filter(f => f.status === "MODIFIED").length;
  const deleted  = files.filter(f => f.status === "DELETED").length;
  const pct      = total > 0 ? Math.round((ok / total) * 100) : 0;

  setText("countTotal",    total);
  setText("countOK",       ok);
  setText("countModified", modified);
  setText("countDeleted",  deleted);
  setText("integrityPct",  total > 0 ? pct + "%" : "—");

  const bar = document.getElementById("integrityBar");
  if (bar) bar.style.width = pct + "%";
}

/* --- Donut chart --- */
function renderDonutChart(files) {
  const canvas = document.getElementById("donutChart");
  if (!canvas || typeof Chart === "undefined") return;

  const ok       = files.filter(f => f.status === "OK").length;
  const modified = files.filter(f => f.status === "MODIFIED").length;
  const deleted  = files.filter(f => f.status === "DELETED").length;
  const total    = files.length;
  const pct      = total > 0 ? Math.round((ok / total) * 100) : 0;

  setText("donutPct", total > 0 ? pct + "%" : "—");

  const data = {
    labels:   ["Secure", "Modified", "Deleted"],
    datasets: [{
      data:            [ok, modified, deleted],
      backgroundColor: ["#22c55e", "#ef4444", "#f59e0b"],
      borderColor:     ["#22c55e", "#ef4444", "#f59e0b"],
      borderWidth:     2,
      hoverOffset:     4,
    }],
  };

  if (_donutChart) {
    _donutChart.data = data;
    _donutChart.update();
    return;
  }

  _donutChart = new Chart(canvas, {
    type: "doughnut",
    data,
    options: {
      cutout: "72%",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: ctx => ` ${ctx.label}: ${ctx.parsed}`,
          },
        },
      },
    },
  });
}

/* --- Activity bar chart: event counts by type from last 100 logs --- */
function renderActivityChart(logs) {
  const canvas = document.getElementById("activityChart");
  if (!canvas || typeof Chart === "undefined") return;

  // Count events by type
  const counts = {};
  logs.forEach(e => { counts[e.event_type] = (counts[e.event_type] || 0) + 1; });

  const order  = ["ADDED", "MODIFIED", "DELETED", "RESTORED", "REBASELINED", "REMOVED"];
  const labels = order.filter(k => counts[k]);
  const values = labels.map(k => counts[k]);
  const colors = {
    ADDED:       "#3b82f6",
    MODIFIED:    "#ef4444",
    DELETED:     "#f59e0b",
    RESTORED:    "#10b981",
    REBASELINED: "#8b5cf6",
    REMOVED:     "#6b7280",
  };
  const bgColors = labels.map(k => colors[k] || "#64748b");

  const chartData = {
    labels,
    datasets: [{
      label:           "Events",
      data:            values,
      backgroundColor: bgColors.map(c => c + "99"),
      borderColor:     bgColors,
      borderWidth:     1,
      borderRadius:    4,
    }],
  };

  if (_activityChart) {
    _activityChart.data = chartData;
    _activityChart.update();
    return;
  }

  _activityChart = new Chart(canvas, {
    type: "bar",
    data: chartData,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
      },
      scales: {
        x: {
          ticks: { color: "#64748b", font: { size: 11 } },
          grid:  { color: "#1a2d4f" },
        },
        y: {
          ticks: { color: "#64748b", stepSize: 1 },
          grid:  { color: "#1a2d4f" },
          beginAtZero: true,
        },
      },
    },
  });
}

/* --- Recent events list (top 6) --- */
function renderRecentEvents(logs) {
  const container = document.getElementById("recentEventsList");
  if (!container) return;

  if (logs.length === 0) {
    container.innerHTML = "";
    const es = emptyState("bi-clock", "No events yet", "Events appear after the first scan.");
    container.appendChild(es);
    return;
  }

  container.innerHTML = "";
  const recent = logs.slice(0, 6);
  recent.forEach(ev => {
    const item = document.createElement("div");
    item.className = "event-item";

    const dot = document.createElement("div");
    dot.className = `event-dot event-dot-${ev.event_type.toLowerCase()}`;

    const info = document.createElement("div");
    info.className = "event-info";
    info.style.flex = "1";
    info.style.minWidth = "0";

    const name = document.createElement("div");
    name.className = "event-name";
    // Safe: basename from path, displayed via textContent
    const parts = (ev.filepath || "").replace(/\\/g, "/").split("/");
    name.textContent = parts[parts.length - 1] || ev.filepath;

    const timeEl = document.createElement("div");
    timeEl.className = "event-time";
    timeEl.textContent = (ev.timestamp || "") + "  ·  " + ev.event_type;

    info.appendChild(name);
    info.appendChild(timeEl);
    item.appendChild(dot);
    item.appendChild(info);
    container.appendChild(item);
  });
}

/* Dashboard add-file (quick form in dashboard panel) */
async function addFile() {
  const input    = document.getElementById("filepathInput");
  const feedback = document.getElementById("addFeedback");
  if (!input) return;

  const filepath = input.value.trim();
  if (!filepath) {
    setFeedback(feedback, "warning", "Please enter a file path.");
    return;
  }

  try {
    const data = await apiFetch("/api/add-file", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ filepath }),
    });
    setFeedback(feedback, "success", data.message);
    input.value = "";
    refreshDashboard();
  } catch (err) {
    setFeedback(feedback, "error", err.message);
  }
}

/* Enter key in dashboard filepath input */
document.addEventListener("DOMContentLoaded", () => {
  const inp = document.getElementById("filepathInput");
  if (inp) inp.addEventListener("keydown", e => { if (e.key === "Enter") addFile(); });
});

/* Scan Now (shared by dashboard and files page) */
async function scanNow() {
  const btn = document.getElementById("scanNowBtn");
  if (btn) {
    btn.disabled = true;
    btn.classList.add("scanning");
    const orig = btn.innerHTML;
    btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status"></span> Scanning…`;

    try {
      const data = await apiFetch("/api/scan-now", { method: "POST" });
      showToast("success", "Scan Complete", data.message);
      // Refresh whichever page we're on
      const page = detectPage();
      if (page === "dashboard") refreshDashboard();
      if (page === "files")     refreshFilesTable();
    } catch (err) {
      showToast("error", "Scan Failed", err.message);
    } finally {
      btn.disabled = false;
      btn.classList.remove("scanning");
      btn.innerHTML = orig;
    }
  }
}


/* ============================================================
   6. Files page
   ============================================================ */
function initFiles() {
  loadConfig();
  refreshFilesTable();
  _refreshTimer = setInterval(refreshFilesTable, 15000);

  // Enter key in modal input
  const inp = document.getElementById("modalFilepathInput");
  if (inp) inp.addEventListener("keydown", e => { if (e.key === "Enter") submitAddFile(); });

  // Close modals on backdrop click
  ["addModal", "detailModal", "confirmModal", "historyModal"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", e => { if (e.target === el) el.classList.remove("open"); });
  });
}

async function refreshFilesTable() {
  try {
    const files = await loadStatus();
    updateTopbar(files);
    _allFiles = files;
    applyFilters();
  } catch (err) {
    const tbody = document.getElementById("filesTableBody");
    if (tbody) {
      tbody.innerHTML = "";
      tbody.appendChild(errorRow(6, "Failed to load files: " + err.message));
    }
  }
}

function applyFilters() {
  const search = (document.getElementById("searchInput")?.value || "").toLowerCase();
  const status = document.getElementById("statusFilter")?.value || "";

  const filtered = _allFiles.filter(f => {
    const matchSearch = !search ||
      f.filename.toLowerCase().includes(search) ||
      f.filepath.toLowerCase().includes(search);
    const matchStatus = !status || f.status === status;
    return matchSearch && matchStatus;
  });

  renderFilesTable(filtered);

  const label = document.getElementById("fileCountLabel");
  if (label) label.textContent = `${filtered.length} of ${_allFiles.length} files`;
}

function renderFilesTable(files) {
  const tbody = document.getElementById("filesTableBody");
  if (!tbody) return;

  tbody.innerHTML = "";

  if (files.length === 0) {
    const es = emptyState("bi-shield", "No files found", "Add a file or adjust your search filters.");
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.appendChild(es);
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  files.forEach(f => {
    const tr = document.createElement("tr");
    if (f.status === "MODIFIED") tr.classList.add("row-modified");
    if (f.status === "DELETED")  tr.classList.add("row-deleted");

    // File cell
    const tdFile = document.createElement("td");
    const nameDiv = document.createElement("div");
    nameDiv.className = "file-name-cell";
    const nm = document.createElement("div");
    nm.className = "file-name";
    nm.textContent = f.filename;        // safe
    const pth = document.createElement("div");
    pth.className = "file-path";
    pth.textContent = shortenPath(f.filepath, 60);  // safe
    pth.title = f.filepath;
    nameDiv.appendChild(nm);
    nameDiv.appendChild(pth);
    tdFile.appendChild(nameDiv);

    // Status badge
    const tdStatus = document.createElement("td");
    tdStatus.appendChild(makeBadge(f.status));

    // Baseline hash
    const tdBase = document.createElement("td");
    tdBase.className = "hash-cell";
    tdBase.textContent = f.baseline_hash ? f.baseline_hash.substring(0, 12) + "…" : "—";

    // Current hash
    const tdCur = document.createElement("td");
    tdCur.className = "hash-cell";
    tdCur.textContent = f.current_hash ? f.current_hash.substring(0, 12) + "…" : "—";

    // Last checked
    const tdChk = document.createElement("td");
    tdChk.style.fontSize = "0.78rem";
    tdChk.style.color = "var(--fg-text-muted)";
    tdChk.textContent = f.last_checked || "Not scanned yet";

    // Actions
    const tdAct = document.createElement("td");
    tdAct.style.textAlign = "center";
    tdAct.style.whiteSpace = "nowrap";

    const detailBtn = makeBtn("outline", "bi-eye", "View Details", () => openDetailModal(f));
    const rebaseBtn = makeBtn("warning", "bi-arrow-repeat", "Re-baseline",
      () => promptConfirm("rebaseline", f.id,
        `Accept the current hash as the new trusted baseline for "${f.filename}"? This will clear the MODIFIED alert.`,
        "fg-btn-warning"),
      f.status === "OK" || f.status === "DELETED");

    const removeBtn = makeBtn("danger", "bi-trash", "Remove from monitoring",
      () => promptConfirm("remove", f.id,
        `Stop monitoring "${f.filename}"? The actual file on disk will NOT be deleted.`,
        "fg-btn-danger"));

    detailBtn.className += " fg-btn-sm me-1";
    rebaseBtn.className += " fg-btn-sm me-1";
    removeBtn.className += " fg-btn-sm";

    tdAct.appendChild(detailBtn);
    tdAct.appendChild(rebaseBtn);
    tdAct.appendChild(removeBtn);

    tr.appendChild(tdFile);
    tr.appendChild(tdStatus);
    tr.appendChild(tdBase);
    tr.appendChild(tdCur);
    tr.appendChild(tdChk);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

/* ---- Add file modal ---- */
function openAddModal() {
  document.getElementById("modalFilepathInput").value = "";
  document.getElementById("addModalFeedback").textContent = "";
  document.getElementById("addModal")?.classList.add("open");
  setTimeout(() => document.getElementById("modalFilepathInput")?.focus(), 50);
}

function closeAddModal() {
  document.getElementById("addModal")?.classList.remove("open");
}

async function submitAddFile() {
  const input    = document.getElementById("modalFilepathInput");
  const feedback = document.getElementById("addModalFeedback");
  const filepath = input?.value.trim();

  if (!filepath) {
    setFeedback(feedback, "warning", "Please enter a file path.");
    return;
  }

  try {
    const data = await apiFetch("/api/add-file", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ filepath }),
    });
    showToast("success", "File Added", data.message);
    closeAddModal();
    refreshFilesTable();
  } catch (err) {
    setFeedback(feedback, "error", err.message);
  }
}

/* ---- Detail modal ---- */
function openDetailModal(f) {
  const content = document.getElementById("detailModalContent");
  const actions = document.getElementById("detailModalActions");
  if (!content || !actions) return;

  content.innerHTML = "";
  actions.innerHTML = "";

  const rows = [
    ["Filename",     f.filename],
    ["Full Path",    f.filepath],
    ["Status",       null],       // badge rendered separately
    ["Added At",     f.added_at || "—"],
    ["Last Checked", f.last_checked || "Not scanned yet"],
    ["Baseline Hash", f.baseline_hash || "—"],
    ["Current Hash",  f.current_hash  || "—"],
  ];

  rows.forEach(([label, value]) => {
    const row = document.createElement("div");
    row.className = "modal-detail-row";

    const lbl = document.createElement("span");
    lbl.className = "modal-detail-label";
    lbl.textContent = label;

    const val = document.createElement("div");
    val.className = "modal-detail-value";

    if (label === "Status") {
      val.appendChild(makeBadge(f.status));
    } else if (label === "Baseline Hash" || label === "Current Hash") {
      const hashWrap = document.createElement("div");
      hashWrap.style.display = "flex";
      hashWrap.style.alignItems = "center";
      hashWrap.style.gap = "6px";
      hashWrap.style.justifyContent = "flex-end";

      const hashSpan = document.createElement("span");
      hashSpan.className = "hash-full";
      hashSpan.style.fontSize = "0.70rem";
      hashSpan.textContent = value;   // safe

      const copyBtn = document.createElement("button");
      copyBtn.className = "copy-btn";
      copyBtn.title = "Copy hash";
      copyBtn.innerHTML = '<i class="bi bi-clipboard"></i>';
      copyBtn.setAttribute("data-hash", value);
      copyBtn.addEventListener("click", () => copyHash(value, copyBtn));

      hashWrap.appendChild(hashSpan);
      if (value !== "—") hashWrap.appendChild(copyBtn);
      val.appendChild(hashWrap);
    } else {
      val.textContent = value;        // safe
    }

    row.appendChild(lbl);
    row.appendChild(val);
    content.appendChild(row);
  });

  // Footer buttons
  const closeBtn = document.createElement("button");
  closeBtn.className = "fg-btn fg-btn-outline";
  closeBtn.textContent = "Close";
  closeBtn.addEventListener("click", closeDetailModal);

  // View History button — always present
  const histBtn = document.createElement("button");
  histBtn.className = "fg-btn fg-btn-outline";
  histBtn.innerHTML = '<i class="bi bi-clock-history me-1"></i> View History';
  histBtn.addEventListener("click", () => {
    closeDetailModal();
    openHistoryModal(f.id, f.filename);
  });
  actions.appendChild(histBtn);

  if (f.status === "MODIFIED") {
    const rebaseBtn = document.createElement("button");
    rebaseBtn.className = "fg-btn fg-btn-warning";
    rebaseBtn.innerHTML = '<i class="bi bi-arrow-repeat me-1"></i> Re-baseline';
    rebaseBtn.addEventListener("click", () => {
      closeDetailModal();
      promptConfirm("rebaseline", f.id,
        `Accept the current hash as the new baseline for "${f.filename}"?`,
        "fg-btn-warning");
    });
    actions.appendChild(rebaseBtn);
  }

  actions.appendChild(closeBtn);
  document.getElementById("detailModal")?.classList.add("open");
}

function closeDetailModal() {
  document.getElementById("detailModal")?.classList.remove("open");
}

function copyHash(hash, btn) {
  if (!hash || hash === "—") return;
  navigator.clipboard.writeText(hash).then(() => {
    const orig = btn.innerHTML;
    btn.innerHTML = '<i class="bi bi-check2"></i>';
    btn.style.color = "var(--fg-ok)";
    setTimeout(() => {
      btn.innerHTML = orig;
      btn.style.color = "";
    }, 1500);
  }).catch(() => showToast("error", "Copy Failed", "Could not access clipboard."));
}

/* ---- History modal ---- */
let _historyFileId   = null;   // monitored file id currently displayed
let _historyEntryId  = null;   // history row id selected for note editing

async function openHistoryModal(fileId, filename) {
  _historyFileId = fileId;
  _historyEntryId = null;

  // Reset note form
  document.getElementById("historyNoteForm").style.display = "none";
  document.getElementById("noteFeedback").textContent = "";

  // Show filename
  const infoEl = document.getElementById("historyFileInfo");
  if (infoEl) infoEl.textContent = filename;      // safe: textContent

  // Load history
  const tbody = document.getElementById("historyTableBody");
  if (tbody) {
    tbody.innerHTML = "";
    tbody.appendChild(loadingRow(7));
  }
  document.getElementById("historyModal")?.classList.add("open");

  try {
    const data = await apiFetch(`/api/file-history/${fileId}`);
    renderHistoryTable(data.history || []);
  } catch (err) {
    if (tbody) {
      tbody.innerHTML = "";
      tbody.appendChild(errorRow(7, "Failed to load history: " + err.message));
    }
  }
}

function renderHistoryTable(history) {
  const tbody = document.getElementById("historyTableBody");
  if (!tbody) return;
  tbody.innerHTML = "";

  if (history.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.appendChild(emptyState("bi-clock-history", "No change history yet",
      "History entries appear after the first modification is detected."));
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  history.forEach(h => {
    const tr = document.createElement("tr");

    // Timestamp
    const tdTs = document.createElement("td");
    tdTs.style.fontSize = "0.78rem";
    tdTs.textContent = h.created_at || "—";       // safe

    // Event badge
    const tdEv = document.createElement("td");
    tdEv.appendChild(makeEventBadge(h.event_type));

    // Severity badge
    const tdSv = document.createElement("td");
    tdSv.appendChild(makeSeverityBadge(h.severity));

    // Old hash
    const tdOld = document.createElement("td");
    tdOld.className = "hash-cell";
    tdOld.textContent = h.old_hash ? h.old_hash.substring(0, 12) + "…" : "—";  // safe
    if (h.old_hash) tdOld.title = h.old_hash;

    // New hash
    const tdNew = document.createElement("td");
    tdNew.className = "hash-cell";
    tdNew.textContent = h.new_hash ? h.new_hash.substring(0, 12) + "…" : "—";  // safe
    if (h.new_hash) tdNew.title = h.new_hash;

    // Classification badge
    const tdCls = document.createElement("td");
    const clsBadge = document.createElement("span");
    const clsMap = {
      expected:     "badge-restored",
      unexpected:   "badge-modified",
      unclassified: "badge-removed",
    };
    clsBadge.className   = "fg-badge " + (clsMap[h.classification] || "badge-removed");
    clsBadge.textContent = h.classification;      // safe
    if (h.notes) clsBadge.title = h.notes;
    tdCls.appendChild(clsBadge);

    // Note button
    const tdNote = document.createElement("td");
    tdNote.style.textAlign = "center";
    const noteBtn = makeBtn("outline", "bi-pencil", "Add / edit investigation note",
      () => openNoteForm(h));
    noteBtn.className += " fg-btn-sm";
    tdNote.appendChild(noteBtn);

    tr.appendChild(tdTs);
    tr.appendChild(tdEv);
    tr.appendChild(tdSv);
    tr.appendChild(tdOld);
    tr.appendChild(tdNew);
    tr.appendChild(tdCls);
    tr.appendChild(tdNote);
    tbody.appendChild(tr);
  });
}

function openNoteForm(h) {
  _historyEntryId = h.id;

  // Populate form with existing values
  const sel = document.getElementById("noteClassification");
  if (sel) sel.value = h.classification || "unclassified";

  const txt = document.getElementById("noteText");
  if (txt) txt.value = h.notes || "";

  const lbl = document.getElementById("noteEntryLabel");
  if (lbl) lbl.textContent = (h.created_at || "") + " — " + h.event_type;  // safe

  document.getElementById("noteFeedback").textContent = "";
  document.getElementById("historyNoteForm").style.display = "block";
}

function cancelHistoryNote() {
  _historyEntryId = null;
  document.getElementById("historyNoteForm").style.display = "none";
}

async function saveHistoryNote() {
  if (!_historyEntryId) return;
  const classification = document.getElementById("noteClassification")?.value || "unclassified";
  const notes = document.getElementById("noteText")?.value || "";

  try {
    await apiFetch(`/api/file-history/${_historyEntryId}/note`, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ classification, notes }),
    });
    setFeedback(document.getElementById("noteFeedback"), "success", "Saved.");
    // Reload history table to show updated classification
    const data = await apiFetch(`/api/file-history/${_historyFileId}`);
    renderHistoryTable(data.history || []);
    document.getElementById("historyNoteForm").style.display = "none";
    _historyEntryId = null;
  } catch (err) {
    setFeedback(document.getElementById("noteFeedback"), "error", err.message);
  }
}

function closeHistoryModal() {
  _historyEntryId = null;
  document.getElementById("historyModal")?.classList.remove("open");
  document.getElementById("historyNoteForm").style.display = "none";
}


/* ---- Confirm dialog ---- */
function promptConfirm(type, id, message, btnClass) {
  _pendingAction = { type, id };
  const msg = document.getElementById("confirmMessage");
  const btn = document.getElementById("confirmOkBtn");
  if (msg) msg.textContent = message;   // safe
  if (btn) {
    btn.className = "fg-btn " + (btnClass || "fg-btn-primary");
    btn.textContent = type === "remove" ? "Remove" : "Re-baseline";
  }
  document.getElementById("confirmModal")?.classList.add("open");
}

function closeConfirmModal() {
  _pendingAction = null;
  document.getElementById("confirmModal")?.classList.remove("open");
}

async function confirmAction() {
  if (!_pendingAction) return;
  const { type, id } = _pendingAction;
  closeConfirmModal();

  try {
    const url  = type === "remove"
      ? `/api/remove-file/${id}`
      : `/api/rebaseline/${id}`;
    const data = await apiFetch(url, { method: "POST" });
    showToast("success", type === "remove" ? "Removed" : "Re-baselined", data.message);
    refreshFilesTable();
  } catch (err) {
    showToast("error", "Action Failed", err.message);
  }
}


/* ============================================================
   7. Logs page
   ============================================================ */
function initLogs() {
  refreshLogs();
}

async function refreshLogs() {
  const tbody = document.getElementById("logsTableBody");
  if (tbody) {
    tbody.innerHTML = "";
    tbody.appendChild(loadingRow(6));
  }

  try {
    await loadLogs();
    applyLogFilters();
  } catch (err) {
    if (tbody) {
      tbody.innerHTML = "";
      tbody.appendChild(errorRow(6, "Failed to load logs: " + err.message));
    }
  }
}

// Called by logs.html extra_js block and by Refresh button
async function loadLogs() {
  _allLogs = await apiFetch("/api/logs");
  applyLogFilters();
  return _allLogs;
}

function applyLogFilters() {
  const search = (document.getElementById("logSearch")?.value || "").toLowerCase();
  const type   = document.getElementById("logTypeFilter")?.value || "";

  const filtered = _allLogs.filter(e => {
    const matchSearch = !search ||
      (e.filepath || "").toLowerCase().includes(search);
    const matchType = !type || e.event_type === type;
    return matchSearch && matchType;
  });

  renderLogsTable(filtered);

  const label = document.getElementById("logCountLabel");
  if (label) label.textContent = `${filtered.length} of ${_allLogs.length} events`;
}

function renderLogsTable(logs) {
  const tbody = document.getElementById("logsTableBody");
  if (!tbody) return;

  tbody.innerHTML = "";

  if (logs.length === 0) {
    const es = emptyState("bi-journal-x", "No events found", "Events are recorded after the first scan.");
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.appendChild(es);
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  logs.forEach(ev => {
    const tr = document.createElement("tr");

    // ID
    const tdId = document.createElement("td");
    tdId.style.color    = "var(--fg-text-muted)";
    tdId.style.fontSize = "0.78rem";
    tdId.textContent = ev.id;

    // Timestamp
    const tdTs = document.createElement("td");
    tdTs.style.fontSize = "0.82rem";
    tdTs.textContent = ev.timestamp || "—";

    // Event type badge
    const tdType = document.createElement("td");
    tdType.appendChild(makeEventBadge(ev.event_type));

    // File path
    const tdPath = document.createElement("td");
    tdPath.style.fontSize = "0.82rem";
    const parts = (ev.filepath || "").replace(/\\/g, "/").split("/");
    const basename = parts[parts.length - 1] || ev.filepath;
    tdPath.title = ev.filepath;        // safe attribute
    tdPath.textContent = basename;     // safe

    // Old hash
    const tdOld = document.createElement("td");
    tdOld.className  = "hash-cell";
    tdOld.textContent = ev.old_hash ? ev.old_hash.substring(0, 12) + "…" : "—";

    // New hash
    const tdNew = document.createElement("td");
    tdNew.className  = "hash-cell";
    tdNew.textContent = ev.new_hash ? ev.new_hash.substring(0, 12) + "…" : "—";

    tr.appendChild(tdId);
    tr.appendChild(tdTs);
    tr.appendChild(tdType);
    tr.appendChild(tdPath);
    tr.appendChild(tdOld);
    tr.appendChild(tdNew);
    tbody.appendChild(tr);
  });
}


/* ============================================================
   8. Shared DOM utilities
   ============================================================ */

/** Set textContent of element by id */
function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
}

/** Shorten a long path for display */
function shortenPath(path, max = 55) {
  if (!path || path.length <= max) return path;
  return "…" + path.slice(-(max - 1));
}

/** Build a status badge element (safe DOM construction) */
function makeBadge(status) {
  const span = document.createElement("span");
  const map  = { OK: "badge-ok", MODIFIED: "badge-modified", DELETED: "badge-deleted" };
  span.className   = "fg-badge " + (map[status] || "badge-removed");
  span.textContent = status;   // safe
  return span;
}

/** Build an event-type badge element */
function makeEventBadge(type) {
  const span = document.createElement("span");
  const map  = {
    ADDED:       "badge-added",
    MODIFIED:    "badge-modified",
    DELETED:     "badge-deleted",
    RESTORED:    "badge-restored",
    REBASELINED: "badge-rebaselined",
    REMOVED:     "badge-removed",
  };
  span.className   = "fg-badge " + (map[type] || "badge-removed");
  span.textContent = type;     // safe
  return span;
}

/** Build a small action button */
function makeBtn(variant, icon, title, onClick, disabled = false) {
  const btn = document.createElement("button");
  btn.className = `fg-btn fg-btn-${variant}`;
  btn.title = title;
  btn.disabled = disabled;
  btn.innerHTML = `<i class="bi ${icon}"></i>`;
  btn.addEventListener("click", onClick);
  return btn;
}

/** Empty-state block */
function emptyState(icon, title, sub) {
  const wrap = document.createElement("div");
  wrap.className = "empty-state";

  const ic = document.createElement("div");
  ic.className = "empty-icon";
  ic.innerHTML = `<i class="bi ${icon}"></i>`;

  const t = document.createElement("div");
  t.className   = "empty-title";
  t.textContent = title;    // safe

  const s = document.createElement("div");
  s.className   = "empty-sub";
  s.textContent = sub;      // safe

  wrap.appendChild(ic);
  wrap.appendChild(t);
  wrap.appendChild(s);
  return wrap;
}

/** Single loading table row */
function loadingRow(colspan) {
  const tr = document.createElement("tr");
  tr.className = "loading-row";
  const td = document.createElement("td");
  td.colSpan = colspan;
  td.style.padding    = "40px";
  td.style.textAlign  = "center";
  td.style.color      = "var(--fg-text-muted)";
  td.textContent = "Loading…";
  tr.appendChild(td);
  return tr;
}

/** Single error table row */
function errorRow(colspan, message) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = colspan;
  td.style.padding   = "30px";
  td.style.textAlign = "center";
  td.style.color     = "var(--fg-modified)";
  td.textContent = message;   // safe
  tr.appendChild(td);
  return tr;
}

/** Inline feedback message (non-toast) */
function setFeedback(el, type, message) {
  if (!el) return;
  const colors = {
    success: "var(--fg-ok)",
    error:   "var(--fg-modified)",
    warning: "var(--fg-deleted)",
  };
  el.style.color = colors[type] || "var(--fg-text-secondary)";
  el.textContent = message;   // safe
}

/** escHtml — used only for HTML attribute values, not for text content */
function escHtml(str) {
  if (str == null) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}


/* ============================================================
   9. Topbar: unread alert badge (runs on every page)
   ============================================================ */
async function refreshAlertBadge() {
  try {
    const data = await apiFetch("/api/alerts/unread-count");
    const badge = document.getElementById("alertNavBadge");
    if (!badge) return;
    if (data.unread > 0) {
      badge.textContent = data.unread;
      badge.style.display = "";
    } else {
      badge.style.display = "none";
    }
  } catch (_) {}
}

// Poll unread count every 15 s on all pages
document.addEventListener("DOMContentLoaded", () => {
  refreshAlertBadge();
  setInterval(refreshAlertBadge, 15000);
});


/* ============================================================
   10. Alerts page
   ============================================================ */
let _allAlerts = [];

function initAlerts() {
  refreshAlerts();
}

async function refreshAlerts() {
  try {
    _allAlerts = await apiFetch("/api/alerts?limit=200");
    renderAlertSummary(_allAlerts);
    applyAlertFilters();
    renderTimeline(_allAlerts.slice(0, 20));
  } catch (err) {
    const c = document.getElementById("alertListContainer");
    if (c) { c.innerHTML = ""; c.appendChild(makeErrorCard("Failed to load alerts: " + err.message)); }
  }
}

function renderAlertSummary(alerts) {
  setText("countCritical", alerts.filter(a => a.severity === "CRITICAL").length);
  setText("countHigh",     alerts.filter(a => a.severity === "HIGH").length);
  setText("countMedium",   alerts.filter(a => a.severity === "MEDIUM").length);
  setText("countUnread",   alerts.filter(a => !a.is_read).length);
}

function applyAlertFilters() {
  const search   = (document.getElementById("alertSearch")?.value   || "").toLowerCase();
  const severity = document.getElementById("severityFilter")?.value || "";
  const readVal  = document.getElementById("readFilter")?.value     || "";

  const filtered = _allAlerts.filter(a => {
    const ms = !search   || a.filepath.toLowerCase().includes(search) || a.filename.toLowerCase().includes(search);
    const sv = !severity || a.severity === severity;
    const rv = !readVal  || (readVal === "true" ? a.is_read : !a.is_read);
    return ms && sv && rv;
  });

  renderAlertList(filtered);
  const lbl = document.getElementById("alertCountLabel");
  if (lbl) lbl.textContent = `${filtered.length} of ${_allAlerts.length} alerts`;
}

function renderAlertList(alerts) {
  const container = document.getElementById("alertListContainer");
  if (!container) return;
  container.innerHTML = "";

  if (alerts.length === 0) {
    const card = document.createElement("div");
    card.className = "fg-card";
    card.appendChild(emptyState("bi-shield-check", "No alerts found", "Adjust your filters or run a scan."));
    container.appendChild(card);
    return;
  }

  alerts.forEach(a => {
    const card = document.createElement("div");
    card.className = "fg-card mb-2";
    card.style.cursor = "pointer";
    card.style.opacity = a.is_read ? "0.65" : "1";
    card.style.borderLeft = `4px solid ${severityColor(a.severity)}`;
    card.addEventListener("click", () => openAlertModal(a));

    const row = document.createElement("div");
    row.style.display = "flex";
    row.style.alignItems = "flex-start";
    row.style.gap = "12px";

    const dot = document.createElement("div");
    dot.style.width = "10px";
    dot.style.height = "10px";
    dot.style.borderRadius = "50%";
    dot.style.background = severityColor(a.severity);
    dot.style.flexShrink = "0";
    dot.style.marginTop = "4px";

    const info = document.createElement("div");
    info.style.flex = "1";
    info.style.minWidth = "0";

    const topRow = document.createElement("div");
    topRow.style.display = "flex";
    topRow.style.justifyContent = "space-between";
    topRow.style.flexWrap = "wrap";
    topRow.style.gap = "6px";

    const left = document.createElement("div");
    left.style.display = "flex";
    left.style.alignItems = "center";
    left.style.gap = "8px";

    const svBadge = makeSeverityBadge(a.severity);
    const typeBadge = makeEventBadge(a.alert_type);
    if (!a.is_read) {
      const unreadDot = document.createElement("span");
      unreadDot.style.cssText = "width:7px;height:7px;border-radius:50%;background:var(--fg-cyan);display:inline-block;";
      left.appendChild(unreadDot);
    }
    left.appendChild(svBadge);
    left.appendChild(typeBadge);

    const ts = document.createElement("span");
    ts.style.fontSize = "0.72rem";
    ts.style.color = "var(--fg-text-muted)";
    ts.textContent = a.created_at || "—";

    topRow.appendChild(left);
    topRow.appendChild(ts);

    const msgEl = document.createElement("div");
    msgEl.style.fontSize = "0.85rem";
    msgEl.style.color = "var(--fg-text-primary)";
    msgEl.style.marginTop = "4px";
    msgEl.textContent = a.message;    // safe

    const pathEl = document.createElement("div");
    pathEl.style.fontSize = "0.72rem";
    pathEl.style.color = "var(--fg-text-muted)";
    pathEl.style.marginTop = "2px";
    pathEl.textContent = shortenPath(a.filepath, 65);    // safe

    info.appendChild(topRow);
    info.appendChild(msgEl);
    info.appendChild(pathEl);
    row.appendChild(dot);
    row.appendChild(info);
    card.appendChild(row);
    container.appendChild(card);
  });
}

function renderTimeline(alerts) {
  const tl = document.getElementById("alertTimeline");
  if (!tl) return;
  tl.innerHTML = "";
  if (alerts.length === 0) {
    tl.appendChild(emptyState("bi-clock", "No events yet", "Events appear after the first scan."));
    return;
  }
  alerts.forEach(a => {
    const item = document.createElement("div");
    item.className = "event-item";

    const dot = document.createElement("div");
    dot.className = `event-dot event-dot-${a.alert_type.toLowerCase()}`;

    const info = document.createElement("div");
    info.className = "event-info";
    info.style.flex = "1";

    const nm = document.createElement("div");
    nm.className = "event-name";
    nm.style.display = "flex";
    nm.style.alignItems = "center";
    nm.style.gap = "6px";
    nm.appendChild(makeSeverityBadge(a.severity));
    const fnSpan = document.createElement("span");
    fnSpan.textContent = a.filename;   // safe
    nm.appendChild(fnSpan);

    const tmEl = document.createElement("div");
    tmEl.className = "event-time";
    tmEl.textContent = a.created_at + "  ·  " + a.alert_type;

    info.appendChild(nm);
    info.appendChild(tmEl);
    item.appendChild(dot);
    item.appendChild(info);
    tl.appendChild(item);
  });
}

function openAlertModal(a) {
  const content = document.getElementById("alertDetailContent");
  const actions = document.getElementById("alertDetailActions");
  if (!content || !actions) return;
  content.innerHTML = "";
  actions.innerHTML = "";

  const rows = [
    ["Severity",   null],
    ["Type",       null],
    ["Message",    a.message],
    ["File",       a.filename],
    ["Path",       a.filepath],
    ["Detected",   a.created_at || "—"],
    ["Old Hash",   a.old_hash || "—"],
    ["New Hash",   a.new_hash || "—"],
    ["Status",     a.is_read ? "Read" : "Unread"],
  ];

  rows.forEach(([label, value]) => {
    const row = document.createElement("div");
    row.className = "modal-detail-row";
    const lbl = document.createElement("span");
    lbl.className = "modal-detail-label";
    lbl.textContent = label;
    const val = document.createElement("div");
    val.className = "modal-detail-value";
    if (label === "Severity") val.appendChild(makeSeverityBadge(a.severity));
    else if (label === "Type") val.appendChild(makeEventBadge(a.alert_type));
    else { val.textContent = value || "—"; }     // safe
    row.appendChild(lbl);
    row.appendChild(val);
    content.appendChild(row);
  });

  const closeBtn = document.createElement("button");
  closeBtn.className = "fg-btn fg-btn-outline";
  closeBtn.textContent = "Close";
  closeBtn.addEventListener("click", closeAlertModal);

  if (!a.is_read) {
    const readBtn = document.createElement("button");
    readBtn.className = "fg-btn fg-btn-primary";
    readBtn.innerHTML = '<i class="bi bi-check2 me-1"></i> Mark as Read';
    readBtn.addEventListener("click", async () => {
      await markAlertRead(a.id);
      closeAlertModal();
    });
    actions.appendChild(readBtn);
  }
  actions.appendChild(closeBtn);
  document.getElementById("alertDetailModal")?.classList.add("open");
}

function closeAlertModal() {
  document.getElementById("alertDetailModal")?.classList.remove("open");
}

async function markAlertRead(alertId) {
  try {
    await apiFetch(`/api/alerts/${alertId}/read`, { method: "POST" });
    showToast("info", "Alert Dismissed", "Marked as read.");
    refreshAlerts();
    refreshAlertBadge();
  } catch (err) { showToast("error", "Error", err.message); }
}

async function markAllRead() {
  try {
    await apiFetch("/api/alerts/read-all", { method: "POST" });
    showToast("success", "Done", "All alerts marked as read.");
    refreshAlerts();
    refreshAlertBadge();
  } catch (err) { showToast("error", "Error", err.message); }
}

function severityColor(sev) {
  return { CRITICAL: "var(--fg-modified)", HIGH: "#f97316", MEDIUM: "var(--fg-deleted)", LOW: "var(--fg-text-muted)" }[sev] || "var(--fg-text-muted)";
}

function makeSeverityBadge(sev) {
  const span = document.createElement("span");
  const cls  = { CRITICAL: "badge-modified", HIGH: "badge-deleted", MEDIUM: "badge-rebaselined", LOW: "badge-removed" };
  span.className   = "fg-badge " + (cls[sev] || "badge-removed");
  span.textContent = sev;    // safe
  return span;
}

function makeErrorCard(msg) {
  const c = document.createElement("div");
  c.className = "fg-card";
  const p = document.createElement("p");
  p.style.color = "var(--fg-modified)";
  p.style.padding = "20px";
  p.textContent = msg;    // safe
  c.appendChild(p);
  return c;
}


/* ============================================================
   11. Settings page
   ============================================================ */
function initSettings() {
  loadSettings();

  // Sync CSS toggle appearance when checkbox changes
  const cb = document.getElementById("browserNotifToggle");
  if (cb) cb.addEventListener("change", syncToggleUI);
}

async function loadSettings() {
  try {
    const s = await apiFetch("/api/settings");

    const inp = document.getElementById("scanIntervalInput");
    if (inp) { inp.value = s.scan_interval; inp.min = s.scan_interval_min; inp.max = s.scan_interval_max; }

    const hintEl = document.getElementById("intervalHint");
    if (hintEl) hintEl.textContent = `Range: ${s.scan_interval_min} – ${s.scan_interval_max} seconds. Changes take effect immediately.`;

    setText("lastScanDisplay", s.last_scan_time || "Not yet scanned");
    setText("nextScanDisplay", s.next_run_time  || (s.scheduler_running ? "Pending…" : "Scheduler stopped"));
    setText("monitorRootDisplay", s.monitor_root || "—");

    const dot  = document.getElementById("schedulerDot");
    const stxt = document.getElementById("schedulerStatusText");
    if (dot && stxt) {
      dot.className = s.scheduler_running ? "status-dot" : "status-dot alert";
      stxt.textContent = s.scheduler_running ? "Running" : "Stopped";
    }

    const cb = document.getElementById("browserNotifToggle");
    if (cb) { cb.checked = s.browser_notifications; syncToggleUI(); }

    updatePermStatus();
  } catch (err) {
    setFeedback(document.getElementById("settingsFeedback"), "error", "Failed to load settings: " + err.message);
  }
}

async function saveScanInterval() {
  const inp = document.getElementById("scanIntervalInput");
  const fb  = document.getElementById("settingsFeedback");
  if (!inp) return;
  const val = parseInt(inp.value, 10);
  if (isNaN(val)) { setFeedback(fb, "error", "Please enter a valid number."); return; }
  try {
    const data = await apiFetch("/api/settings", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_interval: val }),
    });
    setFeedback(fb, "success", data.message);
    showToast("success", "Settings Saved", data.message);
    loadSettings();
  } catch (err) { setFeedback(fb, "error", err.message); }
}

async function saveBrowserNotif() {
  const cb  = document.getElementById("browserNotifToggle");
  const enabled = cb?.checked || false;
  syncToggleUI();

  if (enabled) {
    // Request browser permission only when user explicitly enables it
    if (typeof Notification !== "undefined" && Notification.permission === "default") {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        cb.checked = false;
        syncToggleUI();
        showToast("warning", "Permission Denied", "Browser notifications require permission.");
        return;
      }
    }
  }

  try {
    await apiFetch("/api/settings", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ browser_notifications: enabled }),
    });
    updatePermStatus();
  } catch (err) { showToast("error", "Error", err.message); }
}

function syncToggleUI() {
  const cb    = document.getElementById("browserNotifToggle");
  const track = document.getElementById("toggleTrack");
  const thumb = document.getElementById("toggleThumb");
  if (!cb || !track || !thumb) return;
  if (cb.checked) {
    track.style.background = "var(--fg-cyan)";
    thumb.style.transform  = "translateX(20px)";
  } else {
    track.style.background = "var(--fg-navy-border)";
    thumb.style.transform  = "translateX(0)";
  }
}

function updatePermStatus() {
  const el = document.getElementById("notifPermStatus");
  if (!el) return;
  if (typeof Notification === "undefined") {
    el.textContent = "Browser notifications are not supported in this browser.";
    el.style.color = "var(--fg-text-muted)";
    return;
  }
  const perm = Notification.permission;
  el.style.color = perm === "granted" ? "var(--fg-ok)" : "var(--fg-text-muted)";
  el.textContent = {
    granted: "✓ Permission granted — notifications are active.",
    denied:  "✗ Permission denied in browser settings.",
    default: "Permission not yet requested.",
  }[perm] || "";
}


/* ============================================================
   12. Browser notifications for new CRITICAL/HIGH alerts
   ============================================================ */
let _lastAlertCount = -1;

async function checkForNewAlerts() {
  try {
    const data  = await apiFetch("/api/alerts/unread-count");
    const count = data.unread || 0;

    if (_lastAlertCount >= 0 && count > _lastAlertCount) {
      // New alert(s) arrived since last check — show toast
      const diff = count - _lastAlertCount;
      showToast("warning", "New Security Alert",
        `${diff} new unread alert${diff > 1 ? "s" : ""} detected.`, 6000);

      // Browser notification (only if permission granted and user enabled it)
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        const pref = await apiFetch("/api/settings").catch(() => ({}));
        if (pref.browser_notifications) {
          new Notification("FileGuard Alert", {
            body: `${diff} new integrity alert${diff > 1 ? "s" : ""} detected.`,
            icon: "/static/vendor/bootstrap-icons.min.css",    // placeholder
          });
        }
      }
    }
    _lastAlertCount = count;
  } catch (_) {}
}

// Poll for new alerts every 15 s on all pages
document.addEventListener("DOMContentLoaded", () => {
  setTimeout(checkForNewAlerts, 3000);        // initial check after 3s
  setInterval(checkForNewAlerts, 15000);
});


/* ============================================================
   Override detectPage() to handle new pages
   ============================================================ */
// Re-define detectPage to include the new pages
function detectPage() {
  if (document.getElementById("donutChart"))       return "dashboard";
  if (document.getElementById("filesTable"))       return "files";
  if (document.getElementById("logsTable"))        return "logs";
  if (document.getElementById("alertListContainer")) return "alerts";
  if (document.getElementById("scanIntervalInput")) return "settings";
  return "";
}

// Extend the DOMContentLoaded init for new pages
document.addEventListener("DOMContentLoaded", () => {
  const page = detectPage();
  if (page === "alerts")   initAlerts();
  if (page === "settings") initSettings();
});

