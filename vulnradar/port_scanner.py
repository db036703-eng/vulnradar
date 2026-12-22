"""TCP port scanner restricted to a predefined list of common ports."""

from __future__ import annotations

import errno
import ipaddress
import socket
from collections.abc import Callable

from vulnradar.models import COMMON_PORTS, PortResult, TargetInfo
from vulnradar.validator import validate_common_ports, validate_timeout

ProgressCallback = Callable[[int, int, PortResult], None]

# Cross-platform errno values indicating a port is actively closed (refused).
_REFUSED_ERRNOS = {
    errno.ECONNREFUSED,
    10061,  # Windows WSAECONNREFUSED
}

# Cross-platform errno values indicating filtering or unreachable paths.
_FILTERED_ERRNOS = {
    errno.ETIMEDOUT,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    10060,  # Windows WSAETIMEDOUT
    10065,  # Windows WSAEHOSTUNREACH
    10051,  # Windows WSAENETUNREACH
}


def _select_address_family(addr: str) -> int:
    """Return AF_INET6 for IPv6 literals and AF_INET otherwise."""
    try:
        parsed = ipaddress.ip_address(addr)
        return socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
    except ValueError:
        return socket.AF_INET


def scan_single_port(host: str, port: int, timeout: float = 1.5) -> PortResult:
    """Probe a single TCP port using a standard socket connection.

    States:
    - open: TCP handshake succeeded.
    - closed: Remote host actively refused the connection (RST).
    - filtered: Connection timed out or host/network was unreachable.
    - error: Unexpected socket or resolution error.
    """
    validate_common_ports([port])
    timeout = validate_timeout(timeout)
    service = COMMON_PORTS[port]
    family = _select_address_family(host)

    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            target_addr = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
            sock.connect(target_addr)
            return PortResult(
                port=port,
                service=service,
                state="open",
                detail="TCP connection accepted",
            )
    except ConnectionRefusedError:
        return PortResult(
            port=port,
            service=service,
            state="closed",
            detail="Connection refused by host",
        )
    except (socket.timeout, TimeoutError):
        return PortResult(
            port=port,
            service=service,
            state="filtered",
            detail=f"Connection timed out after {timeout:.1f}s (no response)",
        )
    except socket.gaierror as exc:
        return PortResult(
            port=port,
            service=service,
            state="error",
            detail=f"Name resolution failed: {exc}",
        )
    except OSError as exc:
        if exc.errno in _REFUSED_ERRNOS:
            return PortResult(
                port=port,
                service=service,
                state="closed",
                detail="Connection refused by host",
            )
        if exc.errno in _FILTERED_ERRNOS:
            return PortResult(
                port=port,
                service=service,
                state="filtered",
                detail=f"Filtered or unreachable: {exc.strerror or exc}",
            )
        return PortResult(
            port=port,
            service=service,
            state="error",
            detail=f"Socket error: {exc.strerror or exc}",
        )


def scan_common_ports(
    target: TargetInfo,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    progress_callback: ProgressCallback | None = None,
) -> list[PortResult]:
    """Scan only the predefined common TCP ports on a validated target."""
    selected_ports = validate_common_ports(ports)
    timeout = validate_timeout(timeout)
    connect_host = target.resolved_ip or target.host

    results: list[PortResult] = []
    total = len(selected_ports)

    for index, port in enumerate(selected_ports, start=1):
        result = scan_single_port(connect_host, port, timeout=timeout)
        results.append(result)
        if progress_callback is not None:
            progress_callback(index, total, result)

    return results
