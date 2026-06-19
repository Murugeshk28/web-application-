# Web Application Vulnerability Scanner
### OWASP Top 10 — Final Year Project (BSc / BCA / BTech)

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red)
![Status](https://img.shields.io/badge/Status-Academic%20Project-yellow)

An automated, Python-based web application vulnerability scanner that detects
five critical OWASP Top 10 security issues. Built for educational use and ethical
penetration testing practice.

---

## Features

- **SQL Injection** detection via payload injection and error-string analysis
- **Cross-Site Scripting (XSS)** detection — reflected XSS via form inputs
- **CSRF** detection — checks POST forms for missing CSRF tokens
- **Directory Traversal** detection via path traversal payloads
- **Broken Authentication** detection — tests default/weak credentials
- **Security Header Check** — inspects HTTP response headers
- **SQLite Storage** — all findings saved to local database
- **Text Report** — auto-generated timestamped report after every scan

---

## Project Structure

```
web-application-vulnerability-scanner/
│
├── web_application.py     # Main scanner — all modules included
├── scan_results.db        # SQLite database (auto-created on first run)
├── report_*.txt           # Auto-generated scan reports
├── PROJECT_REPORT.md      # Full academic project report
├── README.md              # This file
└── requirements.txt       # Python dependencies
```

---

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/web-vuln-scanner.git
cd web-vuln-scanner

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

```bash
python web_application.py <target_url>
```

**Examples:**
```bash
# Scan a target (only scan sites you have permission to test)
python web_application.py http://testphp.vulnweb.com

# The scanner will automatically:
# 1. Crawl forms on the page
# 2. Run all 5 attack modules
# 3. Check security headers
# 4. Save results to scan_results.db
# 5. Generate a report_<timestamp>.txt file
```

---

## Safe Test Targets (Legal — Intentionally Vulnerable)

| Site | Purpose |
|------|---------|
| http://testphp.vulnweb.com | Acunetix demo — SQL, XSS testing |
| http://zero.webappsecurity.com | WebApp Security demo |
| DVWA (local Docker) | Full OWASP testing lab |
| WebGoat (local) | OWASP educational app |

> **Never scan a website you do not own or have explicit written permission to test.**

---

## Vulnerabilities Detected

| # | Vulnerability | OWASP Category | Severity |
|---|---------------|----------------|----------|
| 1 | SQL Injection | A03:2021 | Critical |
| 2 | Cross-Site Scripting | A03:2021 | High |
| 3 | CSRF | A01:2021 | Medium |
| 4 | Directory Traversal | A01:2021 | Critical |
| 5 | Broken Authentication | A07:2021 | Critical |
| 6 | Missing Security Headers | A05:2021 | Low |

---

## Sample Output

```
=================================================================
  WEB APPLICATION VULNERABILITY SCANNER
  OWASP Top 10 — Final Year Project
=================================================================
  Target : http://testphp.vulnweb.com
  Time   : 2025-06-19 10:30:00
=================================================================

[*] Starting SQL Injection Scan...
    [CRITICAL] SQL Injection detected at http://testphp.vulnweb.com/search.php
               with payload: ' OR '1'='1

[*] Starting XSS Scan...
    [HIGH] XSS vulnerability detected at http://testphp.vulnweb.com/comment.php
           with payload: <script>alert('XSS')</script>

[*] Starting CSRF Scan...
    [MEDIUM] CSRF token missing in POST form at: /guestbook.php

[*] Starting Directory Traversal Scan...
    No Directory Traversal vulnerabilities found.

[*] Starting Broken Authentication Scan...
    No Broken Authentication vulnerabilities detected.

[*] Checking Security Headers...
    [LOW] Missing security header: Content-Security-Policy
    [LOW] Missing security header: X-Frame-Options

[+] Scan complete.
[+] Total vulnerabilities found: 5
[+] Report saved to: report_2025-06-19_10-30-45.txt
```

---

## Requirements

```
requests>=2.28.0
beautifulsoup4>=4.11.0
```

Install with:
```bash
pip install requests beautifulsoup4
```

---

## Disclaimer

This tool is developed **strictly for educational purposes** as part of a final
year academic project. It is designed to be used only on:
- Systems you own
- Systems for which you have explicit written permission to test

Unauthorised use against any system is illegal and unethical.
The developers assume no responsibility for misuse of this tool.

---

## Technologies Used

- **Python 3.8+**
- **requests** — HTTP requests
- **BeautifulSoup4** — HTML parsing
- **SQLite3** — Result storage (built-in)
- **urllib.parse** — URL manipulation (built-in)

---

## Author

**Student Name:** ___________________________
**Roll Number:** ___________________________
**Institution:** ___________________________
**Department:** Computer Science / Information Technology
**Academic Year:** 2024–2025
**Guide:** ___________________________

---

## License

MIT License — Free to use for educational purposes with attribution.
