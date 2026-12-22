"""HTTP and HTTPS security header and availability scanner."""

from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlparse

import requests

from vulnradar import __version__
from vulnradar.models import (
    HTTPProbeResult,
    HTTPScanResult,
    REQUIRED_SECURITY_HEADERS,
    TargetInfo,
    VERSION_DISCLOSURE_HEADERS,
)
from vulnradar.validator import validate_timeout

USER_AGENT = f"VulnRadar/{__version__} (Authorized Defensive Security Assessment)"
MAX_REDIRECTS = 3


def _format_url(scheme: str, host: str, port: int) -> str:
    """Build a properly formatted URL, bracketing IPv6 literals and omitting default ports."""
    formatted_host = host
    try:
        if ipaddress.ip_address(host).version == 6:
            formatted_host = f"[{host}]"
    except ValueError:
        pass

    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{formatted_host}/"
    return f"{scheme}://{formatted_host}:{port}/"


def _normalize_headers(headers: requests.structures.CaseInsensitiveDict[str]) -> dict[str, str]:
    """Convert response headers to a plain dict preserving canonical casing."""
    return {str(k): str(v) for k, v in headers.items()}


def _analyze_security_headers(
    scheme: str,
    headers: dict[str, str],
) -> tuple[dict[str, str], list[str], list[str]]:
    """Inspect required HTTP security headers and validate common directives."""
    lower_map = {k.lower(): v for k, v in headers.items()}
    present: dict[str, str] = {}
    missing: list[str] = []
    issues: list[str] = []

    for header in REQUIRED_SECURITY_HEADERS:
        key = header.lower()
        # HSTS is only honored by browsers over HTTPS responses.
        if key == "strict-transport-security" and scheme != "https":
            continue

        value = lower_map.get(key)
        if value is None or not value.strip():
            missing.append(header)
        else:
            present[header] = value.strip()

    # Check specific header quality where simple deterministic rules apply.
    xcto = lower_map.get("x-content-type-options")
    if xcto is not None and xcto.strip().lower() != "nosniff":
        issues.append(
            f"X-Content-Type-Options is set to '{xcto.strip()}' instead of 'nosniff'."
        )

    xfo = lower_map.get("x-frame-options")
    if xfo is not None:
        xfo_norm = xfo.strip().upper()
        if xfo_norm not in ("DENY", "SAMEORIGIN") and not xfo_norm.startswith("ALLOW-FROM "):
            issues.append(
                f"X-Frame-Options has an unrecognized directive: '{xfo.strip()}'."
            )

    csp = lower_map.get("content-security-policy")
    if "X-Frame-Options" in missing and csp and "frame-ancestors" in csp.lower():
        issues.append(
            "X-Frame-Options is absent, though CSP defines 'frame-ancestors' for modern browsers."
        )

    hsts = lower_map.get("strict-transport-security")
    if scheme == "https" and hsts is not None and "max-age=" not in hsts.lower():
        issues.append(
            f"Strict-Transport-Security is missing a valid 'max-age' directive: '{hsts.strip()}'."
        )

    return present, missing, issues


def _extract_version_headers(headers: dict[str, str]) -> dict[str, str]:
    """Extract headers that may reveal server or software version details."""
    found: dict[str, str] = {}
    lower_lookup = {k.lower(): (k, v) for k, v in headers.items()}
    for name in VERSION_DISCLOSURE_HEADERS:
        entry = lower_lookup.get(name.lower())
        if entry and entry[1].strip():
            found[name] = entry[1].strip()
    return found


def probe_http_endpoint(
    scheme: str,
    host: str,
    port: int,
    timeout: float = 3.0,
    session: requests.Session | None = None,
) -> HTTPProbeResult:
    """Send a safe HTTP(S) GET request and analyze response security headers."""
    timeout = validate_timeout(timeout)
    url = _format_url(scheme, host, port)
    client = session or requests.Session()
    req_headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"}

    try:
        response = client.get(
            url,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=False,
            verify=True,
        )
    except requests.exceptions.SSLError as exc:
        return HTTPProbeResult(
            scheme=scheme,
            url=url,
            available=False,
            error=f"TLS verification failed: {exc}",
        )
    except requests.exceptions.ConnectTimeout:
        return HTTPProbeResult(
            scheme=scheme,
            url=url,
            available=False,
            error=f"Connection timed out after {timeout:.1f}s",
        )
    except requests.exceptions.ReadTimeout:
        return HTTPProbeResult(
            scheme=scheme,
            url=url,
            available=False,
            error=f"Read timed out after {timeout:.1f}s",
        )
    except requests.exceptions.ConnectionError as exc:
        return HTTPProbeResult(
            scheme=scheme,
            url=url,
            available=False,
            error=f"Could not connect: {exc}",
        )
    except requests.exceptions.RequestException as exc:
        return HTTPProbeResult(
            scheme=scheme,
            url=url,
            available=False,
            error=f"HTTP request error: {exc}",
        )

    redirects_to_https = False
    final_url = response.url
    if scheme == "http" and response.status_code in (301, 302, 303, 307, 308):
        location = response.headers.get("Location", "")
        if location:
            resolved_loc = urljoin(url, location)
            final_url = resolved_loc
            if urlparse(resolved_loc).scheme.lower() == "https":
                redirects_to_https = True

    headers = _normalize_headers(response.headers)
    present, missing, issues = _analyze_security_headers(scheme, headers)
    version_headers = _extract_version_headers(headers)

    return HTTPProbeResult(
        scheme=scheme,
        url=url,
        available=True,
        status_code=response.status_code,
        final_url=final_url,
        redirects_to_https=redirects_to_https,
        headers=headers,
        present_security_headers=present,
        missing_security_headers=missing,
        header_issues=issues,
        version_headers=version_headers,
    )


def scan_http_security(
    target: TargetInfo,
    timeout: float = 3.0,
) -> HTTPScanResult:
    """Check both HTTP and HTTPS availability, redirects, headers, and version disclosure."""
    timeout = validate_timeout(timeout)

    with requests.Session() as session:
        http_result = probe_http_endpoint(
            "http", target.host, target.http_port, timeout=timeout, session=session
        )
        https_result = probe_http_endpoint(
            "https", target.host, target.https_port, timeout=timeout, session=session
        )

    uses_https = bool(https_result.available or http_result.redirects_to_https)

    return HTTPScanResult(
        http=http_result,
        https=https_result,
        uses_https=uses_https,
    )
