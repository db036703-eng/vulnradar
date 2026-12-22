"""Command-line interface for VulnRadar."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from vulnradar import __app_name__, __version__
from vulnradar.classifier import classify_findings
from vulnradar.http_scanner import scan_http_security
from vulnradar.models import (
    AUTHORIZATION_WARNING,
    COMMON_PORTS,
    HTTPScanResult,
    PortResult,
    ScanResult,
    Severity,
    TLSResult,
    TargetInfo,
)
from vulnradar.port_scanner import scan_common_ports
from vulnradar.reporter import generate_html_report, generate_json_report
from vulnradar.tls_scanner import inspect_tls
from vulnradar.validator import (
    ValidationError,
    parse_ports_argument,
    validate_target,
    validate_timeout,
)
from vulnradar.version_checker import analyze_versions_from_http

BANNER = rf"""
__     __      _       ____            _            
\ \   / /   _| |_ __ |  _ \ __ _  __| | __ _ _ __ 
 \ \ / / | | | | '_ \| |_) / _` |/ _` |/ _` | '__|
  \ V /| |_| | | | | |  _ < (_| | (_| | (_| | |   
   \_/  \__,_|_|_| |_|_| \_\__,_|\__,_|\__,_|_|   
       Network & Web Vulnerability Scanner v{__version__}
"""


def _safe_filename(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "target"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnradar",
        description=(
            "VulnRadar - Defensive Network & Web Vulnerability Scanner "
            "(for localhost and explicitly authorized targets only)."
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Single hostname, IP address, or HTTP(S) URL (e.g., localhost, 127.0.0.1, http://127.0.0.1:8000).",
    )
    parser.add_argument(
        "--ports",
        help="Comma-separated subset of predefined common TCP ports (no ranges allowed).",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        help="Custom HTTP port to inspect (default: 80, or port from URL).",
    )
    parser.add_argument(
        "--https-port",
        type=int,
        help="Custom HTTPS port to inspect (default: 443, or port from URL).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.5,
        help="Socket and HTTP timeout in seconds (0.1 to 10.0, default: 1.5).",
    )
    parser.add_argument(
        "--skip-ports",
        action="store_true",
        help="Skip the common TCP port scan.",
    )
    parser.add_argument(
        "--skip-web",
        action="store_true",
        help="Skip HTTP/HTTPS, TLS, and software version checks.",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm explicit authorization when scanning a non-localhost target.",
    )
    parser.add_argument(
        "--export-json",
        help="Path to save the structured JSON report.",
    )
    parser.add_argument(
        "--export-html",
        help="Path to save the readable HTML report.",
    )
    parser.add_argument(
        "--output-dir",
        help="Directory to auto-export both JSON and HTML reports.",
    )
    parser.add_argument(
        "--list-ports",
        action="store_true",
        help="List the predefined common TCP ports and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__app_name__} {__version__}",
    )
    return parser


def run_scan(
    target: TargetInfo,
    *,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    skip_ports: bool = False,
    skip_web: bool = False,
    authorized_flag_used: bool = False,
    stream: object = None,
) -> ScanResult:
    """Execute the configured scan modules and return a consolidated ScanResult."""
    out = stream if stream is not None else sys.stdout

    def log(message: str) -> None:
        print(message, file=out, flush=True)

    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    port_results: list[PortResult] = []
    http_scan: HTTPScanResult | None = None
    tls_result: TLSResult | None = None
    notes: list[str] = []

    if target.resolved_ip is None:
        notes.append(
            f"DNS resolution did not return an IP address for '{target.host}'; "
            "network checks may fail."
        )

    # Step 1: Predefined common TCP port scan
    if not skip_ports:
        selected = ports if ports is not None else sorted(COMMON_PORTS.keys())
        log(f"[1/4] Scanning {len(selected)} predefined common TCP ports on {target.host} (timeout={timeout:.1f}s)...")

        def on_port(idx: int, total: int, res: PortResult) -> None:
            log(f"      ({idx:>2}/{total}) {res.port:>5}/tcp  {res.service:<12} -> {res.state.upper()}")

        port_results = scan_common_ports(
            target,
            ports=selected,
            timeout=timeout,
            progress_callback=on_port,
        )
    else:
        log("[1/4] TCP port scan skipped.")

    # Step 2: HTTP / HTTPS security headers & availability
    if not skip_web:
        log(f"[2/4] Checking HTTP (:{target.http_port}) and HTTPS (:{target.https_port}) availability & security headers...")
        http_scan = scan_http_security(target, timeout=timeout)
        for probe in (http_scan.http, http_scan.https):
            if probe is None:
                continue
            if probe.available:
                redir = " (redirects to HTTPS)" if probe.redirects_to_https else ""
                log(
                    f"      {probe.scheme.upper():<5} {probe.url} -> HTTP {probe.status_code}{redir} "
                    f"| Missing headers: {len(probe.missing_security_headers)}"
                )
            else:
                log(f"      {probe.scheme.upper():<5} {probe.url} -> Unavailable ({probe.error})")

        # Step 3: TLS certificate inspection
        log(f"[3/4] Inspecting TLS certificate on {target.host}:{target.https_port}...")
        tls_result = inspect_tls(target.host, port=target.https_port, timeout=timeout)
        if tls_result.available and tls_result.verified:
            log(
                f"      TLS   Verified ({tls_result.protocol_version}, "
                f"{tls_result.days_until_expiry} day(s) remaining)"
            )
        elif tls_result.available:
            log(f"      TLS   Verification failed: {tls_result.error}")
        else:
            log(f"      TLS   Unavailable: {tls_result.error}")

        # Step 4: Software version disclosure & conservative lifecycle checks
        log("[4/4] Analyzing exposed software version headers...")
        version_observations = analyze_versions_from_http(http_scan)
        log(f"      Found {len(version_observations)} software/header observation(s).")
    else:
        log("[2/4] HTTP/HTTPS security check skipped.")
        log("[3/4] TLS inspection skipped.")
        log("[4/4] Software version check skipped.")
        version_observations = []

    findings = classify_findings(
        target=target,
        ports=port_results,
        http_scan=http_scan,
        tls=tls_result,
        version_observations=version_observations,
    )
    finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    return ScanResult(
        scanner_name=__app_name__,
        scanner_version=__version__,
        started_at=started_at,
        finished_at=finished_at,
        target=target,
        timeout=timeout,
        authorization_notice=AUTHORIZATION_WARNING,
        authorized_flag_used=authorized_flag_used,
        ports=port_results,
        http_scan=http_scan,
        tls=tls_result,
        version_observations=version_observations,
        findings=findings,
        notes=notes,
    )


def print_summary(result: ScanResult, stream: object = None) -> None:
    """Print a concise, human-readable scan summary to stdout."""
    out = stream if stream is not None else sys.stdout
    counts = result.severity_summary()

    print("\n" + "=" * 68, file=out)
    print(f"VulnRadar Scan Summary — Target: {result.target.host}", file=out)
    print("=" * 68, file=out)

    if result.ports:
        open_ports = [p for p in result.ports if p.state == "open"]
        closed_count = sum(1 for p in result.ports if p.state == "closed")
        filtered_count = sum(1 for p in result.ports if p.state == "filtered")
        print(
            f"Ports: {len(open_ports)} open, {closed_count} closed, {filtered_count} filtered "
            f"(out of {len(result.ports)} checked)",
            file=out,
        )
        if open_ports:
            listed = ", ".join(f"{p.port}/{p.service}" for p in open_ports)
            print(f"  Open: {listed}", file=out)

    if result.http_scan is not None:
        print(f"HTTPS Used/Available: {'Yes' if result.http_scan.uses_https else 'No'}", file=out)

    print("\nSeverity Breakdown:", file=out)
    summary_line = "  " + " | ".join(f"{sev.value}: {counts[sev.value]}" for sev in Severity)
    print(summary_line, file=out)

    if result.findings:
        print("\nFindings:", file=out)
        for finding in result.findings:
            print(
                f"  [{finding.severity.value:<13}] [{finding.confidence.value:<14}] "
                f"{finding.id} - {finding.title}",
                file=out,
            )
            print(f"      Evidence: {finding.evidence}", file=out)
    else:
        print("\nNo findings generated.", file=out)
    print("=" * 68, file=out)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    print(BANNER)
    print(AUTHORIZATION_WARNING)
    print()

    if args.list_ports:
        print("Predefined Common TCP Ports:")
        for port, service in sorted(COMMON_PORTS.items()):
            print(f"  {port:>5}/tcp  -  {service}")
        return 0

    if not args.target:
        parser.error("the following argument is required: target (or use --list-ports)")

    if args.skip_ports and args.skip_web:
        print("Error: Cannot skip both port scan and web scan.", file=sys.stderr)
        return 2

    try:
        timeout = validate_timeout(args.timeout)
        selected_ports = parse_ports_argument(args.ports) if args.ports else None
        target = validate_target(
            args.target,
            authorized=args.authorized,
            http_port=args.http_port,
            https_port=args.https_port,
        )
    except ValidationError as exc:
        print(f"Validation Error: {exc}", file=sys.stderr)
        return 2

    try:
        result = run_scan(
            target,
            ports=selected_ports,
            timeout=timeout,
            skip_ports=args.skip_ports,
            skip_web=args.skip_web,
            authorized_flag_used=args.authorized,
        )
    except KeyboardInterrupt:
        print("\nScan cancelled by user.", file=sys.stderr)
        return 130

    print_summary(result)

    # Export reports if requested.
    json_path = Path(args.export_json) if args.export_json else None
    html_path = Path(args.export_html) if args.export_html else None

    if args.output_dir:
        out_dir = Path(args.output_dir)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_host = _safe_filename(target.host)
        if json_path is None:
            json_path = out_dir / f"vulnradar_{safe_host}_{timestamp}.json"
        if html_path is None:
            html_path = out_dir / f"vulnradar_{safe_host}_{timestamp}.html"

    if json_path is not None:
        saved = generate_json_report(result, json_path)
        print(f"JSON report saved to: {saved}")

    if html_path is not None:
        saved = generate_html_report(result, html_path)
        print(f"HTML report saved to: {saved}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
