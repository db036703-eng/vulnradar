"""Target, port, timeout, and authorization validation for VulnRadar."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from vulnradar.models import AUTHORIZATION_WARNING, COMMON_PORTS, TargetInfo

# Strict hostname label regex (RFC 1123 style).
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FORBIDDEN_CHARS_RE = re.compile(r"[\s,;*|&`$(){}\[\]\\<>\"']")

MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 10.0


class ValidationError(ValueError):
    """Raised when scan input fails safety or format validation."""


def is_valid_hostname(host: str) -> bool:
    """Return True if host is a syntactically valid hostname."""
    if not host or len(host) > 253:
        return False
    stripped = host.rstrip(".")
    if not stripped:
        return False
    labels = stripped.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False
    # Reject purely numeric hostnames like "123456" that are not valid IP literals.
    if len(labels) == 1 and labels[0].isdigit():
        return False
    return True


def is_loopback_target(host: str, resolved_ip: str | None = None) -> bool:
    """Return True if the host or resolved IP refers to the local loopback interface."""
    normalized = host.strip().lower().rstrip(".")
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True

    for candidate in (host, resolved_ip):
        if not candidate:
            continue
        try:
            if ipaddress.ip_address(candidate).is_loopback:
                return True
        except ValueError:
            continue
    return False


def validate_timeout(timeout: float) -> float:
    """Ensure connection timeout is within a safe, bounded range."""
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Invalid timeout value: {timeout!r}") from exc

    if not (MIN_TIMEOUT <= value <= MAX_TIMEOUT):
        raise ValidationError(
            f"Timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds."
        )
    return value


def validate_port_number(port: int, label: str = "port") -> int:
    """Ensure a single TCP port number is in the valid range 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValidationError(f"Invalid {label}: {port!r}. Must be an integer between 1 and 65535.")
    return port


def validate_common_ports(ports: list[int] | None) -> list[int]:
    """Restrict port scanning strictly to the predefined COMMON_PORTS list."""
    if not ports:
        return sorted(COMMON_PORTS.keys())

    validated: list[int] = []
    seen: set[int] = set()
    disallowed: list[int] = []

    for port in ports:
        validate_port_number(port)
        if port not in COMMON_PORTS:
            disallowed.append(port)
        elif port not in seen:
            seen.add(port)
            validated.append(port)

    if disallowed:
        allowed_str = ", ".join(str(p) for p in sorted(COMMON_PORTS.keys()))
        bad_str = ", ".join(str(p) for p in disallowed)
        raise ValidationError(
            f"Restricted port(s) requested: {bad_str}. "
            f"VulnRadar only scans predefined common ports: {allowed_str}."
        )

    return sorted(validated)


def parse_ports_argument(raw_ports: str) -> list[int]:
    """Parse a comma-separated list of common ports (no ranges allowed)."""
    if not raw_ports or not raw_ports.strip():
        raise ValidationError("Ports list cannot be empty.")

    if "-" in raw_ports or "*" in raw_ports or "/" in raw_ports:
        raise ValidationError(
            "Port ranges and wildcards are not allowed. "
            "Provide comma-separated ports from the predefined common-port list."
        )

    parsed: list[int] = []
    for item in raw_ports.split(","):
        token = item.strip()
        if not token.isdigit():
            raise ValidationError(f"Invalid port entry: {token!r}.")
        parsed.append(int(token))

    return validate_common_ports(parsed)


def _extract_host_and_port(raw_target: str) -> tuple[str, str | None, int | None]:
    """Parse a bare host/IP or HTTP(S) URL into (host, scheme, port)."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValidationError("Target cannot be empty.")

    # Reject CIDR notation before parsing as a URL so /24 is not mistaken for a path.
    if "/" in cleaned and "://" not in cleaned:
        raise ValidationError(
            "CIDR notation, paths, and network ranges are not permitted. "
            "Specify a single host, IP address, or HTTP(S) URL."
        )

    # Reject shell metacharacters, wildcards, multiple hosts, and whitespace.
    # Allow brackets only for IPv6 literals like [::1] or http://[::1]:8000.
    bracket_stripped = cleaned.replace("[", "").replace("]", "")
    if _FORBIDDEN_CHARS_RE.search(bracket_stripped):
        raise ValidationError(
            f"Target {raw_target!r} contains disallowed characters. "
            "Specify a single hostname, IP address, or HTTP(S) URL."
        )

    # Block simple IP range notation like 127.0.0.1-10.
    if re.search(r"\d+\.\d+\.\d+\.\d+-\d+", cleaned):
        raise ValidationError("IP ranges are not permitted. Specify a single target.")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValidationError(
                f"Unsupported scheme {parsed.scheme!r}. Only http and https URLs are allowed."
            )
        if parsed.username or parsed.password:
            raise ValidationError("Credentials in target URLs are not allowed.")
        if not parsed.hostname:
            raise ValidationError(f"Could not extract hostname from {raw_target!r}.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValidationError(f"Invalid port in target URL {raw_target!r}.") from exc
        return parsed.hostname, parsed.scheme.lower(), port

    # Handle bare IPv6 address (e.g., "::1") without brackets.
    try:
        ipaddress.ip_address(cleaned)
        return cleaned, None, None
    except ValueError:
        pass

    # Handle bracketed IPv6 literal with optional port (e.g., "[::1]:8000").
    if cleaned.startswith("["):
        parsed = urlparse(f"http://{cleaned}")
        if not parsed.hostname:
            raise ValidationError(f"Invalid IPv6 target: {raw_target!r}.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValidationError(f"Invalid port in target {raw_target!r}.") from exc
        return parsed.hostname, None, port

    # Handle hostname or IPv4 with optional :port (e.g., "localhost:8000").
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.split(":", 1)
        if not port_part.isdigit():
            raise ValidationError(f"Invalid port in target {raw_target!r}.")
        return host_part, None, validate_port_number(int(port_part))

    if cleaned.count(":") > 1:
        raise ValidationError(f"Invalid IPv6 or host format: {raw_target!r}.")

    return cleaned, None, None


def resolve_host(host: str) -> str | None:
    """Resolve a hostname to an IP address, returning None on failure."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if infos:
            return str(infos[0][4][0])
    except socket.gaierror:
        return None
    return None


def validate_target(
    raw_target: str,
    *,
    authorized: bool = False,
    http_port: int | None = None,
    https_port: int | None = None,
    resolve_dns: bool = True,
) -> TargetInfo:
    """Validate target format, resolve address, and enforce authorization rules.

    Non-localhost targets are rejected unless `authorized=True` is explicitly supplied.
    """
    host, scheme, url_port = _extract_host_and_port(raw_target)

    # Validate host syntax as either an IP address or valid hostname.
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if not is_ip and not is_valid_hostname(host):
        raise ValidationError(
            f"Invalid hostname or IP address: {host!r}."
        )

    resolved_ip = resolve_host(host) if resolve_dns else (host if is_ip else None)
    localhost = is_loopback_target(host, resolved_ip)

    if not localhost and not authorized:
        raise ValidationError(
            f"Target {host!r} is not localhost.\n"
            f"{AUTHORIZATION_WARNING}\n"
            "Re-run with --authorized only if you have explicit permission to scan this target."
        )

    final_http_port = http_port if http_port is not None else 80
    final_https_port = https_port if https_port is not None else 443

    if url_port is not None:
        if scheme == "https":
            if https_port is None:
                final_https_port = url_port
        else:
            if http_port is None:
                final_http_port = url_port

    validate_port_number(final_http_port, "HTTP port")
    validate_port_number(final_https_port, "HTTPS port")

    return TargetInfo(
        original_input=raw_target.strip(),
        host=host,
        resolved_ip=resolved_ip,
        is_localhost=localhost,
        http_port=final_http_port,
        https_port=final_https_port,
        explicit_scheme=scheme,
    )
