"""
=============================================================
 Web Application Vulnerability Scanner for OWASP Top 10
 Final Year Project - BSc / BCA / BTech
 Language : Python 3
 Modules  : requests, BeautifulSoup, Flask (report UI)
=============================================================
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlencode
import sqlite3
import os
import sys
import datetime

# ─────────────────────────────────────────────
#  DATABASE SETUP  (stores scan results)
# ─────────────────────────────────────────────

DB_FILE = "scan_results.db"

def init_db():
    """Create SQLite database and results table if not present."""
    conn = sqlite3.connect(DB_FILE)
    cur  = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS results (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date   TEXT,
            target_url  TEXT,
            vuln_type   TEXT,
            severity    TEXT,
            description TEXT,
            payload     TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_result(target_url, vuln_type, severity, description, payload="N/A"):
    """Persist a vulnerability finding to the database."""
    conn = sqlite3.connect(DB_FILE)
    cur  = conn.cursor()
    cur.execute("""
        INSERT INTO results (scan_date, target_url, vuln_type, severity, description, payload)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (str(datetime.datetime.now()), target_url, vuln_type, severity, description, payload))
    conn.commit()
    conn.close()

def fetch_all_results():
    """Fetch all saved scan results."""
    conn = sqlite3.connect(DB_FILE)
    cur  = conn.cursor()
    cur.execute("SELECT * FROM results ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    return rows


# ─────────────────────────────────────────────
#  MODULE 1 — URL CRAWLER
# ─────────────────────────────────────────────

def crawl_forms(url):
    """
    Crawl a given URL and extract all HTML <form> elements.
    Returns a list of dicts containing form action, method, and inputs.
    """
    try:
        resp = requests.get(url, timeout=10)
        soup = BeautifulSoup(resp.content, "html.parser")
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Cannot reach {url} — {e}")
        return []

    forms = []
    for form in soup.find_all("form"):
        form_details = {
            "action": form.attrs.get("action", "").strip(),
            "method": form.attrs.get("method", "get").lower(),
            "inputs": []
        }
        for tag in form.find_all(["input", "textarea", "select"]):
            input_type = tag.attrs.get("type", "text")
            input_name = tag.attrs.get("name", "")
            form_details["inputs"].append({"type": input_type, "name": input_name})
        forms.append(form_details)
    return forms


def get_links(url):
    """Extract all internal hyperlinks from a page."""
    try:
        resp = requests.get(url, timeout=10)
        soup = BeautifulSoup(resp.content, "html.parser")
    except requests.exceptions.RequestException:
        return []

    base = "{0.scheme}://{0.netloc}".format(urlparse(url))
    links = set()
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"]
        full = urljoin(base, href)
        if base in full:          # keep only same-domain links
            links.add(full)
    return list(links)


# ─────────────────────────────────────────────
#  MODULE 2 — SQL INJECTION SCANNER
# ─────────────────────────────────────────────

SQL_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1 --",
    "\" OR \"1\"=\"1",
    "'; DROP TABLE users; --",
    "1' ORDER BY 1--",
    "1 UNION SELECT null,null--",
]

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlstate",
    "odbc",
    "syntax error",
]

def scan_sqli(url):
    """Test all forms on a URL for SQL Injection vulnerabilities."""
    print("\n[*] Starting SQL Injection Scan...")
    findings = []
    forms = crawl_forms(url)

    if not forms:
        print("    No forms found.")
        return findings

    for form in forms:
        action = urljoin(url, form["action"]) if form["action"] else url
        for payload in SQL_PAYLOADS:
            data = {}
            for inp in form["inputs"]:
                if inp["type"] in ("text", "search", "email", "password", ""):
                    data[inp["name"]] = payload
                else:
                    data[inp["name"]] = "test"

            try:
                if form["method"] == "post":
                    resp = requests.post(action, data=data, timeout=10)
                else:
                    resp = requests.get(action, params=data, timeout=10)
            except requests.exceptions.RequestException:
                continue

            for err in SQL_ERRORS:
                if err in resp.text.lower():
                    msg = f"SQL Injection detected at {action} with payload: {payload}"
                    print(f"    [CRITICAL] {msg}")
                    save_result(url, "SQL Injection", "Critical", msg, payload)
                    findings.append(msg)
                    break

    if not findings:
        print("    No SQL Injection vulnerabilities found.")
    return findings


# ─────────────────────────────────────────────
#  MODULE 3 — XSS SCANNER
# ─────────────────────────────────────────────

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "'><script>alert(1)</script>",
    "<svg/onload=alert('XSS')>",
    "javascript:alert('XSS')",
    "<body onload=alert('XSS')>",
]

def scan_xss(url):
    """Test forms for reflected Cross-Site Scripting (XSS)."""
    print("\n[*] Starting XSS Scan...")
    findings = []
    forms = crawl_forms(url)

    if not forms:
        print("    No forms found.")
        return findings

    for form in forms:
        action = urljoin(url, form["action"]) if form["action"] else url
        for payload in XSS_PAYLOADS:
            data = {}
            for inp in form["inputs"]:
                data[inp["name"]] = payload

            try:
                if form["method"] == "post":
                    resp = requests.post(action, data=data, timeout=10)
                else:
                    resp = requests.get(action, params=data, timeout=10)
            except requests.exceptions.RequestException:
                continue

            if payload in resp.text:
                msg = f"XSS vulnerability detected at {action} with payload: {payload}"
                print(f"    [HIGH] {msg}")
                save_result(url, "XSS", "High", msg, payload)
                findings.append(msg)

    if not findings:
        print("    No XSS vulnerabilities found.")
    return findings


# ─────────────────────────────────────────────
#  MODULE 4 — CSRF SCANNER
# ─────────────────────────────────────────────

def scan_csrf(url):
    """
    Check forms for missing CSRF tokens.
    A form without a hidden CSRF token field is potentially vulnerable.
    """
    print("\n[*] Starting CSRF Scan...")
    findings = []
    forms = crawl_forms(url)

    csrf_keywords = ["csrf", "token", "_token", "authenticity_token", "csrfmiddlewaretoken"]

    for form in forms:
        if form["method"] == "post":
            has_token = any(
                any(k in (inp["name"] or "").lower() for k in csrf_keywords)
                for inp in form["inputs"]
            )
            if not has_token:
                action = form["action"] or url
                msg = f"CSRF token missing in POST form at: {action}"
                print(f"    [MEDIUM] {msg}")
                save_result(url, "CSRF", "Medium", msg)
                findings.append(msg)

    if not findings:
        print("    No CSRF vulnerabilities detected (or no POST forms found).")
    return findings


# ─────────────────────────────────────────────
#  MODULE 5 — DIRECTORY TRAVERSAL SCANNER
# ─────────────────────────────────────────────

TRAVERSAL_PAYLOADS = [
    "../../../../etc/passwd",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "../../../../windows/win.ini",
    "../../../boot.ini",
    "....//....//....//etc/passwd",
]

TRAVERSAL_SIGNATURES = [
    "root:x:0:0",
    "[boot loader]",
    "[extensions]",
    "for 16-bit app support",
]

def scan_directory_traversal(url):
    """Test URL parameters for directory / path traversal vulnerabilities."""
    print("\n[*] Starting Directory Traversal Scan...")
    findings = []
    parsed = urlparse(url)

    if not parsed.query:
        # Build synthetic test params if no query string exists
        test_params = {"file": "", "page": "", "path": "", "dir": ""}
    else:
        from urllib.parse import parse_qs
        test_params = {k: v[0] for k, v in parse_qs(parsed.query).items()}

    for param in test_params:
        for payload in TRAVERSAL_PAYLOADS:
            test_params[param] = payload
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
            try:
                resp = requests.get(test_url, timeout=10)
            except requests.exceptions.RequestException:
                continue

            for sig in TRAVERSAL_SIGNATURES:
                if sig.lower() in resp.text.lower():
                    msg = f"Directory Traversal at {test_url} with payload: {payload}"
                    print(f"    [CRITICAL] {msg}")
                    save_result(url, "Directory Traversal", "Critical", msg, payload)
                    findings.append(msg)
                    break

    if not findings:
        print("    No Directory Traversal vulnerabilities found.")
    return findings


# ─────────────────────────────────────────────
#  MODULE 6 — BROKEN AUTHENTICATION SCANNER
# ─────────────────────────────────────────────

DEFAULT_CREDENTIALS = [
    ("admin",  "admin"),
    ("admin",  "password"),
    ("admin",  "123456"),
    ("root",   "root"),
    ("test",   "test"),
    ("user",   "user"),
    ("guest",  "guest"),
    ("admin",  ""),
]

def scan_broken_auth(url):
    """
    Attempt login with default / weak credentials on detected login forms.
    Detects broken authentication when default creds succeed.
    """
    print("\n[*] Starting Broken Authentication Scan...")
    findings = []
    forms    = crawl_forms(url)

    for form in forms:
        # Look for forms that contain both username and password fields
        has_user = any("user" in (i["name"] or "").lower() or
                       "email" in (i["name"] or "").lower() or
                       "login" in (i["name"] or "").lower()
                       for i in form["inputs"])
        has_pass = any(i["type"] == "password" for i in form["inputs"])

        if not (has_user and has_pass):
            continue

        action = urljoin(url, form["action"]) if form["action"] else url

        for username, password in DEFAULT_CREDENTIALS:
            data = {}
            for inp in form["inputs"]:
                name = inp["name"]
                if not name:
                    continue
                if inp["type"] == "password":
                    data[name] = password
                elif "user" in name.lower() or "email" in name.lower() or "login" in name.lower():
                    data[name] = username
                else:
                    data[name] = "test"

            try:
                resp = requests.post(action, data=data, timeout=10, allow_redirects=True)
            except requests.exceptions.RequestException:
                continue

            # Heuristic: original login page = fail; redirect elsewhere = success
            failure_keywords = ["invalid", "incorrect", "error", "failed", "wrong"]
            success_keywords = ["logout", "dashboard", "welcome", "profile", "account"]

            resp_lower = resp.text.lower()
            if any(k in resp_lower for k in success_keywords) and \
               not any(k in resp_lower for k in failure_keywords):
                msg = (f"Broken Authentication at {action} — "
                       f"Default credentials accepted: {username}/{password}")
                print(f"    [CRITICAL] {msg}")
                save_result(url, "Broken Authentication", "Critical", msg, f"{username}:{password}")
                findings.append(msg)
                break   # no need to try more credentials for this form

    if not findings:
        print("    No Broken Authentication vulnerabilities detected.")
    return findings


# ─────────────────────────────────────────────
#  MODULE 7 — SECURITY HEADER CHECKER
# ─────────────────────────────────────────────

RECOMMENDED_HEADERS = {
    "X-Content-Type-Options"       : "nosniff",
    "X-Frame-Options"              : "DENY or SAMEORIGIN",
    "X-XSS-Protection"             : "1; mode=block",
    "Strict-Transport-Security"    : "max-age=...",
    "Content-Security-Policy"      : "...",
    "Referrer-Policy"              : "no-referrer",
}

def check_security_headers(url):
    """Verify presence of important HTTP security response headers."""
    print("\n[*] Checking Security Headers...")
    findings = []
    try:
        resp = requests.get(url, timeout=10)
    except requests.exceptions.RequestException as e:
        print(f"    [ERROR] {e}")
        return findings

    for header, expected in RECOMMENDED_HEADERS.items():
        if header not in resp.headers:
            msg = f"Missing security header: {header} (expected: {expected})"
            print(f"    [LOW] {msg}")
            save_result(url, "Missing Security Header", "Low", msg)
            findings.append(msg)
        else:
            print(f"    [OK]  {header}: {resp.headers[header]}")

    return findings


# ─────────────────────────────────────────────
#  MODULE 8 — REPORT GENERATOR
# ─────────────────────────────────────────────

def generate_report(target_url, all_findings):
    """Generate a plain-text vulnerability report."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    report_file = f"report_{timestamp}.txt"

    lines = [
        "=" * 65,
        "  WEB APPLICATION VULNERABILITY SCANNER — SCAN REPORT",
        "=" * 65,
        f"  Target URL : {target_url}",
        f"  Scan Date  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 65,
        "",
    ]

    if not all_findings:
        lines.append("  No vulnerabilities were detected.")
    else:
        lines.append(f"  Total Issues Found: {len(all_findings)}")
        lines.append("")
        for i, finding in enumerate(all_findings, 1):
            lines.append(f"  [{i}] {finding}")
            lines.append("")

    lines += [
        "=" * 65,
        "  Disclaimer: This tool is for educational purposes only.",
        "  Always obtain written permission before scanning any target.",
        "=" * 65,
    ]

    report_text = "\n".join(lines)
    with open(report_file, "w") as f:
        f.write(report_text)

    print(f"\n[+] Report saved to: {report_file}")
    return report_file


# ─────────────────────────────────────────────
#  MAIN SCANNER CONTROLLER
# ─────────────────────────────────────────────

def run_scanner(target_url):
    """
    Orchestrates all scanning modules against the target URL.
    """
    print("=" * 65)
    print("  WEB APPLICATION VULNERABILITY SCANNER")
    print("  OWASP Top 10 — Final Year Project")
    print("=" * 65)
    print(f"  Target : {target_url}")
    print(f"  Time   : {datetime.datetime.now()}")
    print("=" * 65)

    init_db()
    all_findings = []

    all_findings += scan_sqli(target_url)
    all_findings += scan_xss(target_url)
    all_findings += scan_csrf(target_url)
    all_findings += scan_directory_traversal(target_url)
    all_findings += scan_broken_auth(target_url)
    all_findings += check_security_headers(target_url)

    generate_report(target_url, all_findings)

    print("\n[+] Scan complete.")
    print(f"[+] Total vulnerabilities found: {len(all_findings)}")


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python web_application.py <target_url>")
        print("Example: python web_application.py http://testphp.vulnweb.com")
        sys.exit(1)

    target = sys.argv[1]
    if not target.startswith("http"):
        target = "http://" + target

    run_scanner(target)
  