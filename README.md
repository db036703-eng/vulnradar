# VulnRadar – Network & Web Vulnerability Scanner

A clean, modular, beginner-friendly Python cybersecurity internship mini-project that performs **defensive** TCP common-port checks, HTTP security header analysis, TLS certificate inspection, software version disclosure checks, and structured JSON/HTML reporting.

> **Authorization Notice:** Use VulnRadar **only** on `localhost` or systems for which you have explicit written permission to assess. Non-localhost targets are blocked by default unless the `--authorized` flag is explicitly supplied.

---

## Features

1. **Restricted Common TCP Port Scanner (`vulnradar/port_scanner.py`)**
   - Scans a predefined list of 17 common TCP ports (no unrestricted or full-range scanning).
   - Classifies ports as `open`, `closed`, `filtered` (timeout/unreachable), or `error`.
   - Displays standard service names and uses configurable socket timeouts (`0.1`–`10.0s`).

2. **Web Security Scanner (`vulnradar/http_scanner.py`)**
   - Checks HTTP and HTTPS availability and detects HTTP → HTTPS redirects.
   - Evaluates five key security headers:
     - `Content-Security-Policy`
     - `Strict-Transport-Security` (evaluated on HTTPS responses)
     - `X-Content-Type-Options`
     - `X-Frame-Options`
     - `Referrer-Policy`
   - Flags basic directive misconfigurations (e.g., `X-Content-Type-Options` not set to `nosniff`).
   - Detects version disclosure in `Server`, `X-Powered-By`, `X-AspNet-Version`, and `X-Generator`.

3. **TLS / SSL Inspection (`vulnradar/tls_scanner.py`)**
   - Validates certificate trust and hostname via Python's `ssl.create_default_context()`.
   - Reports protocol version, cipher suite, subject, issuer, SANs, validity dates, and days remaining.
   - Clearly reports expired certificates and validation failures.

4. **Software Version Checks (`vulnradar/version_checker.py`)**
   - Parses exposed product and version tokens from HTTP response headers.
   - Flags only well-known End-of-Life (EOL) or legacy major branches as **`Potential Risk`** (never invents CVEs or vulnerability IDs).
   - Clearly separates **`Confirmed`** findings from **`Potential Risk`** findings.

5. **Evidence-Backed Classification (`vulnradar/classifier.py`)**
   - Classifies findings using **Critical**, **High**, **Medium**, **Low**, and **Informational**.
   - Every finding includes a title, description, severity, confidence, evidence, and remediation.

6. **Structured Reports (`vulnradar/reporter.py`)**
   - Exports formatted **JSON** reports (`schema_version: "1.0"`).
   - Exports standalone, responsive **HTML/CSS** reports (offline-ready with HTML escaping to prevent XSS from scanned header values).

7. **Beginner-Friendly CLI (`vulnradar/cli.py`)**
   - Shows live scan progress, authorization banner, summary breakdown, and export options.

---

## Project Structure

```text
vulnradar/
├── vulnradar/
│   ├── __init__.py          # Package metadata & version
│   ├── __main__.py          # Allows `python -m vulnradar`
│   ├── models.py            # Shared dataclasses, Severity/Confidence enums, COMMON_PORTS
│   ├── validator.py         # Input validation, CIDR/range rejection, auth enforcement
│   ├── port_scanner.py      # Predefined common TCP port scanner
│   ├── http_scanner.py      # HTTP/HTTPS availability & security header checks
│   ├── tls_scanner.py       # TLS/SSL certificate & expiry inspection
│   ├── version_checker.py   # Header version extraction & conservative lifecycle checks
│   ├── classifier.py        # Evidence-backed finding generator
│   ├── reporter.py          # JSON and HTML/CSS report exporters
│   └── cli.py               # Command-line interface
├── tests/
│   ├── test_validator.py
│   ├── test_port_scanner.py
│   ├── test_http_scanner.py
│   ├── test_tls_scanner.py
│   ├── test_version_checker.py
│   ├── test_classifier.py
│   └── test_reporter.py
│   └── test_cli.py
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Installation

Requires **Python 3.10+** (tested on Python 3.12).

```bash
git clone <your-repo-url>
cd vulnradar
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

### List predefined common TCP ports

```bash
python -m vulnradar --list-ports
```

### Scan localhost (no extra flag required)

```bash
python -m vulnradar localhost
```

### Scan a local test web server and export both JSON and HTML reports

```bash
python -m vulnradar http://127.0.0.1:8000 --ports 80,443,8000,8080 --timeout 1.5 --output-dir reports
```

### Export to specific report paths

```bash
python -m vulnradar 127.0.0.1 --export-json reports/local.json --export-html reports/local.html
```

### Scan an explicitly authorized non-localhost target

```bash
python -m vulnradar https://authorized-target.example --authorized --output-dir reports
```

### Skip port scan or web checks

```bash
python -m vulnradar localhost --skip-ports --http-port 8000
python -m vulnradar localhost --skip-web
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Security & Scope Restrictions

- Single target per run only; CIDR notation, IP ranges, wildcards, multiple hosts, and shell metacharacters are rejected.
- Port scanning is strictly restricted to the predefined `COMMON_PORTS` list.
- Non-localhost targets require the explicit `--authorized` confirmation flag.
- **No** exploitation, brute-force, credential testing, stealth/SYN evasion, destructive checks, or arbitrary command execution.
- All sockets and HTTP requests enforce bounded timeouts (`0.1`–`10.0s`).

---

## Limitations

- Version checks rely solely on HTTP response headers; Linux distributions often backport security patches without updating banner versions. Therefore, EOL/legacy branch flags are reported as **Potential Risk** and no CVE IDs are asserted.
- TCP `connect()` scanning cannot always distinguish between a silently dropped packet (firewall) and an unresponsive host, so timeouts are reported as `filtered`.
- When TLS verification fails (e.g., self-signed certificate), Python's standard `ssl` module does not return the full parsed peer certificate dictionary; VulnRadar reports the exact verification error message honestly without silently bypassing validation.
- HTTP checks inspect the initial response (`allow_redirects=False`) so HTTP→HTTPS redirects are accurately observed; deep application crawling and authenticated testing are outside scope.

---

## Screenshots

Add screenshots of your terminal scan output and exported HTML report here:

- `docs/screenshots/cli-scan.png` — *CLI scan progress and severity summary*
- `docs/screenshots/html-report.png` — *Exported HTML vulnerability report dashboard*
