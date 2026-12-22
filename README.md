# VulnRadar – Network & Web Vulnerability Scanner

A modular Python-based cybersecurity tool for defensive network and web security assessment. VulnRadar performs restricted TCP port scanning, HTTP security header analysis, TLS certificate inspection, software version checks, and generates structured JSON and HTML reports.

> **Authorization Notice:** Use VulnRadar only on `localhost` or systems for which you have explicit written permission to assess. Non-localhost targets require the `--authorized` flag.

## Screenshots

### 1. Scan Dashboard
![VulnRadar Dashboard](screenshots/01-dashboard.png)

### 2. Vulnerability Findings
![Vulnerability Findings](screenshots/02-vulnerability-findings.png)

### 3. Port Scan Results
![Port Scan Results](screenshots/03-port-scan-results.png)

### 4. Security Analysis
![Security Analysis](screenshots/04-security-analysis.png)

## Features

### 1. Restricted TCP Port Scanner
- Scans a predefined list of 17 common TCP ports.
- Identifies ports as open, closed, filtered, or error.
- Uses configurable socket timeouts between 0.1 and 10 seconds.
- Displays standard service names.

### 2. HTTP & Web Security Scanner
- Checks HTTP and HTTPS availability.
- Detects HTTP-to-HTTPS redirects.
- Evaluates five security headers:
  - Content-Security-Policy
  - Strict-Transport-Security
  - X-Content-Type-Options
  - X-Frame-Options
  - Referrer-Policy
- Identifies server and technology version disclosures.
- Detects basic security header misconfigurations.

### 3. TLS / SSL Inspection
- Validates certificate trust and hostname.
- Reports TLS protocol version and cipher suite.
- Inspects certificate subject, issuer, SANs, and validity dates.
- Reports certificate expiry and validation failures.

### 4. Software Version Checks
- Extracts product and version information from HTTP response headers.
- Identifies known End-of-Life or legacy major versions.
- Distinguishes confirmed findings from potential risks.
- Does not invent CVE identifiers or claim unverified vulnerabilities.

### 5. Evidence-Based Vulnerability Classification

Findings are classified into:
- Critical
- High
- Medium
- Low
- Informational

Each finding includes a description, severity, confidence level, evidence, and remediation guidance.

### 6. JSON & HTML Reporting
- Generates structured JSON reports.
- Creates responsive, standalone HTML reports.
- Escapes dynamic HTML values to help prevent XSS through scanned header values.
- Supports report export to specified paths.

### 7. Command-Line Interface
- Displays scan progress.
- Shows authorization information.
- Provides severity summaries.
- Supports JSON and HTML report generation.

## Technology Stack

- **Language:** Python
- **Networking:** Socket programming
- **Web Analysis:** HTTP/HTTPS
- **Security:** SSL/TLS certificate inspection
- **Reporting:** JSON, HTML, CSS
- **Testing:** Python unittest

## Project Structure

```text
vulnradar/
├── vulnradar/
│   ├── __init__.py
│   ├── __main__.py
│   ├── models.py
│   ├── validator.py
│   ├── port_scanner.py
│   ├── http_scanner.py
│   ├── tls_scanner.py
│   ├── version_checker.py
│   ├── classifier.py
│   ├── reporter.py
│   └── cli.py
├── tests/
│   ├── __init__.py
│   ├── test_validator.py
│   ├── test_port_scanner.py
│   ├── test_http_scanner.py
│   ├── test_tls_scanner.py
│   ├── test_version_checker.py
│   ├── test_classifier.py
│   ├── test_reporter.py
│   └── test_cli.py
├── screenshots/
│   ├── 01-dashboard.png
│   ├── 02-vulnerability-findings.png
│   ├── 03-port-scan-results.png
│   └── 04-security-analysis.png
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

**Requirements:** Python 3.10 or later.

Clone the repository:

```bash
git clone https://github.com/db036703-eng/vulnradar.git
cd vulnradar
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### List predefined ports

```bash
python -m vulnradar --list-ports
```

### Scan localhost

```bash
python -m vulnradar localhost
```

### Scan a local web server

```bash
python -m vulnradar http://127.0.0.1:8000 --ports 80,443,8000,8080 --timeout 1.5 --output-dir reports
```

### Export JSON and HTML reports

```bash
python -m vulnradar 127.0.0.1 --export-json reports/local.json --export-html reports/local.html
```

### Scan an explicitly authorized external target

```bash
python -m vulnradar https://authorized-target.example --authorized --output-dir reports
```

Only use this command when you have explicit permission to assess the target.

### Skip selected scan modules

```bash
python -m vulnradar localhost --skip-ports
```

```bash
python -m vulnradar localhost --skip-web
```

## Running Tests

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

**Test result:** 32 tests passed in the local Windows environment.

## Security & Scope Restrictions

- Scans one target per run.
- Rejects CIDR ranges, wildcards, and multiple-host input.
- Restricts port scanning to predefined common ports.
- Requires explicit authorization for non-localhost targets.
- Does not perform exploitation, brute-force attacks, credential testing, stealth scanning, or destructive checks.
- Uses bounded network timeouts.

## Limitations

- Version checks rely on HTTP response headers. Operating-system distributions may backport security patches without changing version banners, so legacy-version findings are treated as potential risks.
- TCP connection timeouts cannot reliably distinguish a silently dropped packet from an unresponsive host.
- TLS certificate verification failures are reported without silently bypassing validation.
- HTTP checks inspect the initial response rather than performing deep application crawling or authenticated testing.

## Disclaimer

VulnRadar is an educational and defensive security assessment project. It is not a replacement for a professional penetration test or comprehensive vulnerability assessment.

Use it responsibly and only against systems you own or are authorized to test.

---

**Developed as a cybersecurity learning project.**
