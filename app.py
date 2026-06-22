"""
=============================================================
  Web Application Vulnerability Scanner — Flask Backend
  Final Year Project | Developer: Murugesh
=============================================================
"""

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import threading
import uuid
import datetime
import os
import requests as req
from urllib.parse import urljoin, urlparse, urlencode, parse_qs
from bs4 import BeautifulSoup
import sqlite3
import io

# ── Import scanner modules from existing web_application.py ──
from web_application import (
    init_db, save_result,
    scan_sqli, scan_xss, scan_csrf,
    scan_directory_traversal, scan_broken_auth,
    check_security_headers, crawl_forms, get_links
)

app = Flask(__name__, static_folder="static", template_folder="templates")
CORS(app)  # Allow cross-origin requests from the frontend

# ── In-memory job store: job_id → {status, progress, messages, results} ──
jobs = {}
jobs_lock = threading.Lock()


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def is_valid_url(url: str) -> bool:
    """Return True if url has a valid scheme and network location."""
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def update_job(job_id, *, status=None, progress=None, message=None,
               result=None, error=None):
    """Thread-safe update of a job entry."""
    with jobs_lock:
        job = jobs.get(job_id, {})
        if status   is not None: job["status"]   = status
        if progress is not None: job["progress"]  = progress
        if message  is not None: job["messages"].append(message)
        if result   is not None: job["results"].append(result)
        if error    is not None: job["error"]     = error
        jobs[job_id] = job


def severity_from_module(module_name: str) -> str:
    """Map module name to a default severity when none is returned."""
    mapping = {
        "SQL Injection":          "Critical",
        "XSS":                    "High",
        "CSRF":                   "Medium",
        "Directory Traversal":    "Critical",
        "Broken Authentication":  "Critical",
        "Security Headers":       "Low",
        "Open Ports":             "Medium",
    }
    return mapping.get(module_name, "Medium")


def build_result_card(vuln_name, findings, description_if_safe):
    """
    Build a result dict for the frontend.
    findings → list of strings returned by each scanner module.
    """
    if findings:
        return {
            "vulnerability": vuln_name,
            "status":        "Vulnerable",
            "severity":      severity_from_module(vuln_name),
            "description":   findings[0],          # first finding as summary
            "details":       findings,              # all findings
        }
    return {
        "vulnerability": vuln_name,
        "status":        "Not Vulnerable",
        "severity":      "Safe",
        "description":   description_if_safe,
        "details":       [],
    }


def check_open_ports(host: str, ports=(21, 22, 23, 25, 80, 443, 3306, 8080, 8443)):
    """Quick TCP connect scan on common ports."""
    import socket
    open_ports = []
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            result = s.connect_ex((host, port))
            s.close()
            if result == 0:
                open_ports.append(port)
        except Exception:
            pass
    return open_ports


# ─────────────────────────────────────────────
#  BACKGROUND SCANNER THREAD
# ─────────────────────────────────────────────

SCAN_STEPS = {
    "sqli":       ("SQL Injection",         scan_sqli),
    "xss":        ("XSS",                   scan_xss),
    "csrf":       ("CSRF",                  scan_csrf),
    "traversal":  ("Directory Traversal",   scan_directory_traversal),
    "auth":       ("Broken Authentication", scan_broken_auth),
    "headers":    ("Security Headers",      check_security_headers),
}

SAFE_DESCRIPTIONS = {
    "SQL Injection":         "No SQL Injection vulnerabilities detected.",
    "XSS":                   "No XSS vulnerabilities detected.",
    "CSRF":                  "No CSRF issues detected (all POST forms have tokens).",
    "Directory Traversal":   "No directory traversal vulnerabilities found.",
    "Broken Authentication": "No default credentials accepted.",
    "Security Headers":      "All recommended security headers are present.",
    "Open Ports":            "No risky open ports detected.",
}


def run_scan_job(job_id, target_url, selected_tests):
    """Executes selected vulnerability tests in a background thread."""
    init_db()
    total_steps = len(selected_tests) + 1   # +1 for connectivity check
    step = 0

    try:
        # ── Step 0: Connectivity check ──────────────────────────
        update_job(job_id, message="Connecting to target...", progress=5)
        try:
            resp = req.get(target_url, timeout=10)
            resp.raise_for_status()
        except Exception as e:
            update_job(job_id, status="error",
                       error=f"Cannot reach target: {e}", progress=100)
            return

        step += 1
        update_job(job_id, message="Target is reachable. Starting tests...",
                   progress=int((step / total_steps) * 90))

        # ── Open Ports (if selected) ──────────────────────────
        if "ports" in selected_tests:
            update_job(job_id, message="Scanning open ports...")
            host = urlparse(target_url).hostname
            open_ports = check_open_ports(host)
            findings = [f"Open port detected: {p}" for p in open_ports]
            update_job(job_id,
                       result=build_result_card("Open Ports", findings,
                                                SAFE_DESCRIPTIONS["Open Ports"]))
            step += 1
            update_job(job_id, progress=int((step / total_steps) * 90))

        # ── Standard scanner modules ────────────────────────────
        for key, (name, fn) in SCAN_STEPS.items():
            if key not in selected_tests:
                continue
            update_job(job_id, message=f"Testing {name}...")
            try:
                findings = fn(target_url)
            except Exception as e:
                findings = [f"[Scanner Error] {e}"]
            update_job(job_id,
                       result=build_result_card(name, findings,
                                                SAFE_DESCRIPTIONS.get(name, "")))
            step += 1
            update_job(job_id, progress=int((step / total_steps) * 90))

        # ── Done ────────────────────────────────────────────────
        update_job(job_id, status="complete", progress=100,
                   message="Scan completed successfully.")

    except Exception as e:
        update_job(job_id, status="error",
                   error=str(e), progress=100)


# ─────────────────────────────────────────────
#  FLASK ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main frontend page."""
    return send_file("templates/index.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    """
    POST /api/scan
    Body: { "url": "https://...", "tests": ["sqli","xss",...] }
    Returns: { "job_id": "..." }
    """
    data = request.get_json(force=True) or {}
    url  = (data.get("url") or "").strip()
    tests = data.get("tests", [])

    # Validation
    if not url:
        return jsonify({"error": "URL is required"}), 400
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if not is_valid_url(url):
        return jsonify({"error": "Invalid URL format"}), 400
    if not tests:
        return jsonify({"error": "Select at least one scan type"}), 400

    job_id = str(uuid.uuid4())
    with jobs_lock:
        jobs[job_id] = {
            "status":   "running",
            "progress": 0,
            "messages": [],
            "results":  [],
            "error":    None,
            "url":      url,
            "started":  datetime.datetime.now().isoformat(),
        }

    # Run scan in background thread
    t = threading.Thread(target=run_scan_job, args=(job_id, url, tests),
                         daemon=True)
    t.start()

    return jsonify({"job_id": job_id}), 202


@app.route("/api/scan/<job_id>", methods=["GET"])
def poll_scan(job_id):
    """
    GET /api/scan/<job_id>
    Returns current job status, progress, messages, and results.
    """
    with jobs_lock:
        job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/report/<job_id>", methods=["GET"])
def download_report(job_id):
    """
    GET /api/report/<job_id>
    Generates and returns a plain-text scan report as a download.
    """
    with jobs_lock:
        job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    if job["status"] != "complete":
        return jsonify({"error": "Scan not yet complete"}), 400

    target_url = job.get("url", "N/A")
    results    = job.get("results", [])
    started    = job.get("started", "N/A")

    lines = [
        "=" * 65,
        "  WEB APPLICATION VULNERABILITY SCANNER — SCAN REPORT",
        "=" * 65,
        f"  Developer  : Murugesh",
        f"  Target URL : {target_url}",
        f"  Scan Date  : {started}",
        "=" * 65,
        "",
    ]

    vuln_count = sum(1 for r in results if r["status"] == "Vulnerable")
    lines.append(f"  Total Tests  : {len(results)}")
    lines.append(f"  Vulnerabilities Found : {vuln_count}")
    lines.append("")

    for i, r in enumerate(results, 1):
        lines += [
            f"  [{i}] {r['vulnerability']}",
            f"      Status   : {r['status']}",
            f"      Severity : {r['severity']}",
            f"      Summary  : {r['description']}",
        ]
        if r.get("details") and len(r["details"]) > 1:
            for d in r["details"][1:]:
                lines.append(f"               • {d}")
        lines.append("")

    lines += [
        "=" * 65,
        "  Disclaimer: This tool is for educational purposes only.",
        "  Always obtain written permission before scanning any target.",
        "  Final Year Cyber Security Project — Murugesh",
        "=" * 65,
    ]

    report_text = "\n".join(lines)
    timestamp   = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename    = f"vuln_report_{timestamp}.txt"

    buf = io.BytesIO(report_text.encode("utf-8"))
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name=filename,
                     mimetype="text/plain")


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    print("=" * 55)
    print("  Vulnerability Scanner UI — http://127.0.0.1:5000")
    print("  Developer: Murugesh | Final Year Project")
    print("=" * 55)
    app.run(debug=True, host="0.0.0.0", port=5000, use_reloader=False)
