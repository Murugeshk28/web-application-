/**
 * ═══════════════════════════════════════════════════════
 *  Web Application Vulnerability Scanner — Frontend JS
 *  Developer: Murugesh | Final Year Project
 * ═══════════════════════════════════════════════════════
 */

"use strict";

/* ── DOM References ─────────────────────────────────── */
const targetUrl     = document.getElementById("targetUrl");
const btnScan       = document.getElementById("btnScan");
const btnClear      = document.getElementById("btnClear");
const btnReset      = document.getElementById("btnReset");
const btnDownload   = document.getElementById("btnDownload");
const chkAll        = document.getElementById("chkAll");
const testCheckboxes = () => document.querySelectorAll('input[name="test"]');

// Sections
const heroSection     = document.getElementById("hero");
const progressSection = document.getElementById("progressSection");
const resultsSection  = document.getElementById("resultsSection");

// Progress elements
const progressUrl  = document.getElementById("progressUrl");
const pbarFill     = document.getElementById("pbarFill");
const pbarPct      = document.getElementById("pbarPct");
const logBox       = document.getElementById("logBox");

// Results elements
const resultsMeta  = document.getElementById("resultsMeta");
const summaryRow   = document.getElementById("summaryRow");
const cardsGrid    = document.getElementById("cardsGrid");
const reportFilename = document.getElementById("reportFilename");

// Toast
const toast    = document.getElementById("toast");
const toastMsg = document.getElementById("toastMsg");

/* ── State ──────────────────────────────────────────── */
let currentJobId  = null;
let pollInterval  = null;
let seenMessages  = 0;

/* ═══════════════════════════════════════════════════════
   UTILITIES
══════════════════════════════════════════════════════ */

/** Show a toast notification for `duration` ms. */
function showToast(msg, duration = 4000) {
  toastMsg.textContent = msg;
  toast.classList.add("show");
  setTimeout(() => toast.classList.remove("show"), duration);
}

/** Format "YYYY-MM-DDTHH:MM:SS" into a readable string. */
function fmtDate(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

/** Append a new line to the live log box. */
function appendLog(msg) {
  const line = document.createElement("div");
  line.className = "log-line";
  const now = new Date().toLocaleTimeString();
  line.innerHTML = `<span class="log-time">[${now}]</span>
                    <span class="log-msg">${escapeHtml(msg)}</span>`;
  logBox.appendChild(line);
  logBox.scrollTop = logBox.scrollHeight;
}

/** Basic HTML escape to prevent XSS in rendered messages. */
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** Set input / checkbox / button disabled state. */
function setFormDisabled(disabled) {
  targetUrl.disabled = disabled;
  testCheckboxes().forEach(c => c.disabled = disabled);
  chkAll.disabled   = disabled;
  btnScan.disabled  = disabled;
  btnClear.style.display = disabled ? "none" : "";
}

/* ═══════════════════════════════════════════════════════
   "SCAN ALL" CHECKBOX LOGIC
══════════════════════════════════════════════════════ */

chkAll.addEventListener("change", () => {
  testCheckboxes().forEach(c => {
    c.checked = chkAll.checked;
  });
});

// If all individual boxes are checked, tick "Scan All" automatically
testCheckboxes().forEach(cb => {
  cb.addEventListener("change", () => {
    const all   = testCheckboxes();
    const total = all.length;
    const checked = [...all].filter(c => c.checked).length;
    chkAll.checked = checked === total;
  });
});

/* ═══════════════════════════════════════════════════════
   CLEAR BUTTON
══════════════════════════════════════════════════════ */

btnClear.addEventListener("click", () => {
  targetUrl.value = "";
  testCheckboxes().forEach(c => c.checked = false);
  chkAll.checked = false;
  targetUrl.focus();
});

/* ═══════════════════════════════════════════════════════
   NEW SCAN BUTTON
══════════════════════════════════════════════════════ */

btnReset.addEventListener("click", () => {
  // Stop any running poll
  stopPolling();
  currentJobId = null;

  // Reset UI
  progressSection.style.display = "none";
  resultsSection.style.display  = "none";
  heroSection.style.display     = "flex";
  btnReset.style.display        = "none";

  setFormDisabled(false);
  logBox.innerHTML = "";
  seenMessages     = 0;

  pbarFill.style.width     = "0%";
  pbarPct.textContent      = "0%";
  cardsGrid.innerHTML      = "";
  summaryRow.innerHTML     = "";
  resultsMeta.textContent  = "";
});

/* ═══════════════════════════════════════════════════════
   START SCAN
══════════════════════════════════════════════════════ */

btnScan.addEventListener("click", startScan);
targetUrl.addEventListener("keydown", e => {
  if (e.key === "Enter") startScan();
});

async function startScan() {
  const url = targetUrl.value.trim();

  /* ── Client-side validation ── */
  if (!url) {
    showToast("⚠️ Please enter a target URL.");
    targetUrl.focus();
    return;
  }

  // Loose URL check
  const urlPattern = /^(https?:\/\/)?[\w.-]+(\.[\w.-]+)+/i;
  if (!urlPattern.test(url)) {
    showToast("⚠️ Please enter a valid URL (e.g. https://example.com).");
    targetUrl.focus();
    return;
  }

  const selected = [...testCheckboxes()].filter(c => c.checked).map(c => c.value);
  if (selected.length === 0) {
    showToast("⚠️ Select at least one scan type.");
    return;
  }

  /* ── Transition to progress view ── */
  heroSection.style.display     = "none";
  progressSection.style.display = "flex";
  resultsSection.style.display  = "none";
  logBox.innerHTML  = "";
  seenMessages      = 0;
  pbarFill.style.width = "0%";
  pbarPct.textContent  = "0%";
  progressUrl.textContent = url;

  setFormDisabled(true);

  /* ── POST to backend ── */
  try {
    const res = await fetch("/api/scan", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ url, tests: selected }),
    });

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.error || "Server error");
    }

    const data = await res.json();
    currentJobId = data.job_id;
    startPolling(currentJobId);

  } catch (err) {
    progressSection.style.display = "none";
    heroSection.style.display     = "flex";
    setFormDisabled(false);
    showToast(`❌ ${err.message}`);
  }
}

/* ═══════════════════════════════════════════════════════
   POLLING
══════════════════════════════════════════════════════ */

function startPolling(jobId) {
  stopPolling();
  pollInterval = setInterval(() => pollJob(jobId), 1500);
}

function stopPolling() {
  if (pollInterval) {
    clearInterval(pollInterval);
    pollInterval = null;
  }
}

async function pollJob(jobId) {
  try {
    const res  = await fetch(`/api/scan/${jobId}`);
    if (!res.ok) throw new Error("Poll failed");
    const job  = await res.json();

    /* ── Update progress bar ── */
    const pct = job.progress || 0;
    pbarFill.style.width = `${pct}%`;
    pbarPct.textContent  = `${pct}%`;

    /* ── Append new log messages ── */
    const msgs = job.messages || [];
    for (let i = seenMessages; i < msgs.length; i++) {
      appendLog(msgs[i]);
    }
    seenMessages = msgs.length;

    /* ── Done or Error ── */
    if (job.status === "complete") {
      stopPolling();
      showResults(job);
    } else if (job.status === "error") {
      stopPolling();
      progressSection.style.display = "none";
      heroSection.style.display     = "flex";
      setFormDisabled(false);
      showToast(`❌ Scan failed: ${job.error || "Unknown error"}`);
    }

  } catch (err) {
    // Network glitch — keep polling
    console.warn("Poll error:", err);
  }
}

/* ═══════════════════════════════════════════════════════
   RENDER RESULTS
══════════════════════════════════════════════════════ */

function showResults(job) {
  progressSection.style.display = "none";
  resultsSection.style.display  = "block";
  btnReset.style.display        = "";

  const results = job.results || [];

  /* ── Meta line ── */
  resultsMeta.textContent =
    `${escapeHtml(job.url)}  •  Completed: ${fmtDate(job.started)}`;

  /* ── Summary badges ── */
  const totalTests = results.length;
  const vulnCount  = results.filter(r => r.status === "Vulnerable").length;
  const safeCount  = totalTests - vulnCount;

  summaryRow.innerHTML = `
    <div class="summary-badge badge-total">📊 Total: ${totalTests}</div>
    <div class="summary-badge badge-vuln">🔴 Vulnerable: ${vulnCount}</div>
    <div class="summary-badge badge-safe">🟢 Safe: ${safeCount}</div>
  `;

  /* ── Cards ── */
  cardsGrid.innerHTML = "";
  if (results.length === 0) {
    cardsGrid.innerHTML =
      `<p style="color:var(--text-dim);font-size:.9rem;">No results returned.</p>`;
  } else {
    results.forEach(r => cardsGrid.appendChild(buildCard(r)));
  }

  /* ── Report filename ── */
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  reportFilename.textContent = `vuln_report_${ts}.txt`;

  /* ── Smooth scroll to results ── */
  resultsSection.scrollIntoView({ behavior: "smooth" });
}

/** Build a single result card element. */
function buildCard(r) {
  const isVuln    = r.status === "Vulnerable";
  const cardClass = severityClass(r.severity);
  const statusPill = isVuln
    ? `<span class="pill pill-vulnerable">Vulnerable</span>`
    : `<span class="pill pill-safe">Safe</span>`;
  const severityPill =
    `<span class="pill ${severityPillClass(r.severity)}">${escapeHtml(r.severity)}</span>`;

  const iconMap = {
    "SQL Injection":         "💉",
    "XSS":                   "📜",
    "Open Ports":            "🔌",
    "Directory Traversal":   "📂",
    "Security Headers":      "📋",
    "CSRF":                  "🔐",
    "Broken Authentication": "🔑",
  };
  const icon = iconMap[r.vulnerability] || "🔍";

  // Build details section if multiple findings exist
  let detailsHtml = "";
  if (r.details && r.details.length > 1) {
    const items = r.details.map(d =>
      `<div class="detail-item">${escapeHtml(d)}</div>`).join("");
    detailsHtml = `
      <div class="card-details">
        <button class="toggle-details" onclick="toggleDetails(this)">
          ▶ Show ${r.details.length} detail(s)
        </button>
        <div class="detail-list" style="display:none;">${items}</div>
      </div>`;
  }

  const card = document.createElement("div");
  card.className = `result-card ${cardClass}`;
  card.innerHTML = `
    <div class="card-top">
      <div class="card-vuln-name">${icon} ${escapeHtml(r.vulnerability)}</div>
      <div class="card-badges">${statusPill}${severityPill}</div>
    </div>
    <p class="card-desc">${escapeHtml(r.description)}</p>
    ${detailsHtml}
  `;
  return card;
}

/** Toggle detail list visibility. */
function toggleDetails(btn) {
  const list = btn.nextElementSibling;
  const open = list.style.display !== "none";
  list.style.display = open ? "none" : "flex";
  btn.textContent    = open
    ? `▶ Show ${list.children.length} detail(s)`
    : `▼ Hide details`;
}

// Expose to inline onclick
window.toggleDetails = toggleDetails;

function severityClass(sev) {
  const map = {
    Critical: "card-critical",
    High:     "card-high",
    Medium:   "card-medium",
    Low:      "card-low",
    Safe:     "card-safe",
  };
  return map[sev] || "card-safe";
}

function severityPillClass(sev) {
  const map = {
    Critical: "sev-critical",
    High:     "sev-high",
    Medium:   "sev-medium",
    Low:      "sev-low",
    Safe:     "sev-safe",
  };
  return map[sev] || "sev-safe";
}

/* ═══════════════════════════════════════════════════════
   REPORT DOWNLOAD
══════════════════════════════════════════════════════ */

btnDownload.addEventListener("click", () => {
  if (!currentJobId) {
    showToast("No scan job available to download.");
    return;
  }
  // Open download URL in same tab — browser handles file download
  window.location.href = `/api/report/${currentJobId}`;
});
