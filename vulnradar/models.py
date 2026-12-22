"""Data models and shared constants for VulnRadar."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


# Restricted, predefined list of common TCP ports and their typical services.
# VulnRadar intentionally does not support unrestricted or full-range scanning.
COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

# Security headers inspected during HTTP/HTTPS checks.
REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
)

# Response headers that may disclose server/application software versions.
VERSION_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Generator",
)

AUTHORIZATION_WARNING = (
    "AUTHORIZATION NOTICE: Use VulnRadar ONLY on localhost or systems for which "
    "you have explicit written permission to assess. Unauthorized scanning may "
    "violate applicable laws and organizational policies."
)


class Severity(str, Enum):
    """Vulnerability finding severity levels."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}


class Confidence(str, Enum):
    """Distinguishes directly observed facts from potential risks."""

    CONFIRMED = "Confirmed"
    POTENTIAL = "Potential Risk"


@dataclass
class TargetInfo:
    """Validated target details."""

    original_input: str
    host: str
    resolved_ip: str | None
    is_localhost: bool
    http_port: int = 80
    https_port: int = 443
    explicit_scheme: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PortResult:
    """Result of probing a single predefined TCP port."""

    port: int
    service: str
    state: str  # "open", "closed", "filtered", or "error"
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HTTPProbeResult:
    """Result of probing either HTTP or HTTPS on the target."""

    scheme: str
    url: str
    available: bool
    status_code: int | None = None
    final_url: str | None = None
    redirects_to_https: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    present_security_headers: dict[str, str] = field(default_factory=dict)
    missing_security_headers: list[str] = field(default_factory=list)
    header_issues: list[str] = field(default_factory=list)
    version_headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HTTPScanResult:
    """Combined HTTP and HTTPS availability and header inspection results."""

    http: HTTPProbeResult | None = None
    https: HTTPProbeResult | None = None
    uses_https: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "http": self.http.to_dict() if self.http else None,
            "https": self.https.to_dict() if self.https else None,
            "uses_https": self.uses_https,
        }


@dataclass
class TLSResult:
    """Result of TLS/SSL certificate and protocol inspection."""

    host: str
    port: int
    available: bool
    verified: bool = False
    protocol_version: str | None = None
    cipher_name: str | None = None
    subject: str | None = None
    issuer: str | None = None
    san: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    is_expired: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VersionObservation:
    """Exposed software version parsed from a response header."""

    source_header: str
    raw_value: str
    product: str
    version: str | None
    status: str  # "eol_branch", "legacy_branch", "version_disclosed", "product_only"
    confidence: Confidence
    note: str
    reference_branch: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["confidence"] = self.confidence.value
        return data


@dataclass
class Finding:
    """Structured security finding included in CLI, JSON, and HTML reports."""

    id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "category": self.category,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Complete result object returned by a VulnRadar scan."""

    scanner_name: str
    scanner_version: str
    started_at: str
    finished_at: str
    target: TargetInfo
    timeout: float
    authorization_notice: str
    authorized_flag_used: bool
    ports: list[PortResult] = field(default_factory=list)
    http_scan: HTTPScanResult | None = None
    tls: TLSResult | None = None
    version_observations: list[VersionObservation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def severity_summary(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "scanner": {
                "name": self.scanner_name,
                "version": self.scanner_version,
            },
            "scan_metadata": {
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "timeout_seconds": self.timeout,
                "authorization_notice": self.authorization_notice,
                "authorized_flag_used": self.authorized_flag_used,
            },
            "target": self.target.to_dict(),
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": self.severity_summary(),
                "confirmed_findings": sum(
                    1 for f in self.findings if f.confidence == Confidence.CONFIRMED
                ),
                "potential_risk_findings": sum(
                    1 for f in self.findings if f.confidence == Confidence.POTENTIAL
                ),
            },
            "findings": [f.to_dict() for f in self.findings],
            "port_scan": [p.to_dict() for p in self.ports],
            "web_scan": self.http_scan.to_dict() if self.http_scan else None,
            "tls_scan": self.tls.to_dict() if self.tls else None,
            "version_observations": [v.to_dict() for v in self.version_observations],
            "notes": self.notes,
        }
