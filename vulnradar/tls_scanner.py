"""TLS/SSL certificate and protocol inspection module."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from vulnradar.models import TLSResult
from vulnradar.validator import validate_port_number, validate_timeout


def _format_dn(dn_tuples: tuple[Any, ...] | None) -> str | None:
    """Format an OpenSSL subject/issuer RDN tuple into a readable string."""
    if not dn_tuples:
        return None
    parts: list[str] = []
    for rdn in dn_tuples:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def parse_certificate_dict(
    cert: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Extract normalized validity, issuer, subject, and SAN fields from a peer cert dict."""
    current_time = now or datetime.now(timezone.utc)
    not_before_raw = cert.get("notBefore")
    not_after_raw = cert.get("notAfter")

    not_before_iso: str | None = None
    not_after_iso: str | None = None
    days_until_expiry: int | None = None
    is_expired = False

    if isinstance(not_before_raw, str):
        nb_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_before_raw), tz=timezone.utc)
        not_before_iso = nb_dt.isoformat()

    if isinstance(not_after_raw, str):
        na_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after_raw), tz=timezone.utc)
        not_after_iso = na_dt.isoformat()
        delta = na_dt - current_time
        days_until_expiry = int(delta.total_seconds() // 86400)
        is_expired = delta.total_seconds() < 0

    san_entries: list[str] = []
    for entry in cert.get("subjectAltName", ()):
        if len(entry) == 2:
            san_entries.append(f"{entry[0]}:{entry[1]}")

    return {
        "subject": _format_dn(cert.get("subject")),
        "issuer": _format_dn(cert.get("issuer")),
        "san": san_entries,
        "not_before": not_before_iso,
        "not_after": not_after_iso,
        "days_until_expiry": days_until_expiry,
        "is_expired": is_expired,
    }


def inspect_tls(host: str, port: int = 443, timeout: float = 3.0) -> TLSResult:
    """Connect over TLS to inspect protocol version, cipher, and certificate validity."""
    validate_port_number(port, "HTTPS port")
    timeout = validate_timeout(timeout)

    context = ssl.create_default_context()
    # Explicitly disallow obsolete protocol versions if OpenSSL exposes them.
    if hasattr(ssl, "TLSVersion"):
        context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                parsed = parse_certificate_dict(cert)
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                return TLSResult(
                    host=host,
                    port=port,
                    available=True,
                    verified=True,
                    protocol_version=tls_sock.version(),
                    cipher_name=cipher_name,
                    subject=parsed["subject"],
                    issuer=parsed["issuer"],
                    san=parsed["san"],
                    not_before=parsed["not_before"],
                    not_after=parsed["not_after"],
                    days_until_expiry=parsed["days_until_expiry"],
                    is_expired=parsed["is_expired"],
                )
    except ssl.SSLCertVerificationError as exc:
        verify_msg = getattr(exc, "verify_message", None) or str(exc)
        is_expired = "expired" in verify_msg.lower()
        return TLSResult(
            host=host,
            port=port,
            available=True,
            verified=False,
            is_expired=is_expired,
            error=f"Certificate verification failed: {verify_msg}",
        )
    except ssl.SSLError as exc:
        return TLSResult(
            host=host,
            port=port,
            available=False,
            verified=False,
            error=f"TLS handshake failed: {exc}",
        )
    except ConnectionRefusedError:
        return TLSResult(
            host=host,
            port=port,
            available=False,
            error=f"Port {port} refused TLS connection",
        )
    except (socket.timeout, TimeoutError):
        return TLSResult(
            host=host,
            port=port,
            available=False,
            error=f"TLS connection timed out after {timeout:.1f}s",
        )
    except socket.gaierror as exc:
        return TLSResult(
            host=host,
            port=port,
            available=False,
            error=f"Name resolution failed: {exc}",
        )
    except OSError as exc:
        return TLSResult(
            host=host,
            port=port,
            available=False,
            error=f"Connection error: {exc.strerror or exc}",
        )
