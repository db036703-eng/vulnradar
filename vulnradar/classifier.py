"""Evidence-backed vulnerability classification and finding generator."""

from __future__ import annotations

from vulnradar.models import (
    Confidence,
    Finding,
    HTTPProbeResult,
    HTTPScanResult,
    PortResult,
    SEVERITY_ORDER,
    Severity,
    TLSResult,
    TargetInfo,
    VersionObservation,
)

# Header-specific descriptions and remediation guidance.
_HEADER_GUIDANCE: dict[str, tuple[Severity, str, str]] = {
    "Strict-Transport-Security": (
        Severity.MEDIUM,
        "The HTTPS response omits the Strict-Transport-Security (HSTS) header, allowing "
        "clients to attempt unencrypted HTTP connections on subsequent visits.",
        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS "
        "once HTTPS is confirmed to work reliably on the host.",
    ),
    "Content-Security-Policy": (
        Severity.MEDIUM,
        "The HTTP response does not include a Content-Security-Policy (CSP) header. "
        "CSP helps reduce the impact of cross-site scripting (XSS) and unauthorized resource loading.",
        "Define and test a strict `Content-Security-Policy` header tailored to the application's "
        "trusted script, style, image, and frame sources (start with Report-Only mode if needed).",
    ),
    "X-Content-Type-Options": (
        Severity.LOW,
        "The response omits `X-Content-Type-Options: nosniff`, allowing some browsers to "
        "MIME-sniff responses away from the declared Content-Type.",
        "Configure the web server or application to send `X-Content-Type-Options: nosniff`.",
    ),
    "X-Frame-Options": (
        Severity.LOW,
        "The response omits `X-Frame-Options`, which is commonly used alongside CSP "
        "`frame-ancestors` to prevent the page from being embedded in unauthorized frames (clickjacking).",
        "Set `X-Frame-Options: DENY` (or `SAMEORIGIN` if same-origin framing is required) and/or "
        "define a CSP `frame-ancestors` directive.",
    ),
    "Referrer-Policy": (
        Severity.LOW,
        "The response omits the `Referrer-Policy` header, leaving referrer disclosure "
        "behavior to browser defaults.",
        "Send `Referrer-Policy: strict-origin-when-cross-origin` (or a stricter policy such as "
        "`no-referrer`) depending on application needs.",
    ),
}

_SENSITIVE_PORTS: dict[int, tuple[str, str]] = {
    445: (
        "SMB (Server Message Block)",
        "Restrict SMB access to trusted internal networks via firewall rules and disable SMBv1.",
    ),
    3306: (
        "MySQL Database",
        "Bind MySQL to localhost or a private network and restrict external TCP/3306 access with a firewall.",
    ),
    3389: (
        "Remote Desktop Protocol (RDP)",
        "Avoid exposing RDP directly to untrusted networks; place it behind a VPN and enforce MFA.",
    ),
    5432: (
        "PostgreSQL Database",
        "Bind PostgreSQL to localhost or a private subnet and restrict external TCP/5432 access.",
    ),
    6379: (
        "Redis In-Memory Store",
        "Bind Redis to localhost/private interfaces, require authentication/ACLs, and block public TCP/6379 access.",
    ),
}


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"VR-{counter[0]:03d}"


def _classify_ports(
    ports: list[PortResult],
    target: TargetInfo,
    counter: list[int],
) -> list[Finding]:
    findings: list[Finding] = []
    open_ports = [p for p in ports if p.state == "open"]

    for port_res in open_ports:
        evidence = f"TCP port {port_res.port} ({port_res.service}) accepted a connection on {target.host}."

        if port_res.port == 23:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Open Telnet Service (Unencrypted Protocol)",
                    description=(
                        "Telnet (TCP/23) is accepting connections. Telnet transmits session traffic "
                        "without encryption, creating a risk of eavesdropping or credential exposure."
                    ),
                    severity=Severity.HIGH if not target.is_localhost else Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="Network Exposure",
                    evidence=evidence,
                    remediation="Disable Telnet and replace it with SSH (TCP/22) or another encrypted management protocol.",
                )
            )
        elif port_res.port == 21:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Open FTP Service (Potentially Unencrypted)",
                    description=(
                        "FTP (TCP/21) is accepting connections. Standard FTP does not encrypt "
                        "credentials or transferred files unless explicitly configured with FTPS."
                    ),
                    severity=Severity.MEDIUM if not target.is_localhost else Severity.LOW,
                    confidence=Confidence.POTENTIAL,
                    category="Network Exposure",
                    evidence=evidence,
                    remediation="Prefer SFTP (over SSH) or enforce explicit TLS (FTPS) and restrict access to authorized hosts.",
                )
            )
        elif port_res.port in _SENSITIVE_PORTS:
            label, remediation = _SENSITIVE_PORTS[port_res.port]
            if target.is_localhost:
                findings.append(
                    Finding(
                        id=_next_id(counter),
                        title=f"Local Service Listening: {label} (Port {port_res.port})",
                        description=(
                            f"{label} is listening on the loopback interface. This is common during "
                            "local development, but verify it is not unintentionally exposed externally."
                        ),
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.CONFIRMED,
                        category="Network Exposure",
                        evidence=evidence,
                        remediation=remediation,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=_next_id(counter),
                        title=f"Exposed Sensitive Service Port: {label} (Port {port_res.port})",
                        description=(
                            f"{label} is reachable from the scanner over TCP/{port_res.port}. "
                            "Authentication and configuration were not tested, so exposure risk "
                            "depends on access controls and patch status."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.POTENTIAL,
                        category="Network Exposure",
                        evidence=evidence,
                        remediation=remediation,
                    )
                )
        else:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Open TCP Port: {port_res.port} ({port_res.service})",
                    description=(
                        f"Common TCP port {port_res.port} ({port_res.service}) accepted a TCP connection. "
                        "Verify this service is intentionally enabled and required."
                    ),
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    category="Port Inventory",
                    evidence=evidence,
                    remediation="Keep only required services running and enforce least-privilege firewall rules.",
                )
            )

    return findings


def _pick_primary_http_probe(http_scan: HTTPScanResult) -> HTTPProbeResult | None:
    """Prefer the HTTPS response when inspecting headers; fall back to HTTP."""
    if http_scan.https and http_scan.https.available:
        return http_scan.https
    if http_scan.http and http_scan.http.available:
        return http_scan.http
    return None


def _classify_http(
    http_scan: HTTPScanResult | None,
    target: TargetInfo,
    counter: list[int],
) -> list[Finding]:
    if http_scan is None:
        return []

    findings: list[Finding] = []
    http_p = http_scan.http
    https_p = http_scan.https

    # HTTPS usage checks
    if http_p and http_p.available and not http_scan.uses_https:
        sev = Severity.LOW if target.is_localhost else Severity.MEDIUM
        findings.append(
            Finding(
                id=_next_id(counter),
                title="HTTPS Not Available on Target Web Service",
                description=(
                    "The target responded over unencrypted HTTP, while HTTPS was unavailable "
                    "and no redirect to HTTPS was observed. Traffic sent over HTTP is vulnerable "
                    "to interception and modification on untrusted networks."
                ),
                severity=sev,
                confidence=Confidence.CONFIRMED,
                category="Transport Security",
                evidence=(
                    f"HTTP {http_p.url} returned status {http_p.status_code}; "
                    f"HTTPS probe ({https_p.url if https_p else 'N/A'}) error: "
                    f"{https_p.error if https_p and https_p.error else 'unavailable'}."
                ),
                remediation="Enable HTTPS with a valid TLS certificate and redirect HTTP traffic to HTTPS.",
            )
        )
    elif http_p and http_p.available and https_p and https_p.available and not http_p.redirects_to_https:
        findings.append(
            Finding(
                id=_next_id(counter),
                title="HTTP Does Not Redirect to HTTPS",
                description=(
                    "Both HTTP and HTTPS responded, but the initial HTTP request did not return "
                    "a redirect to HTTPS."
                ),
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category="Transport Security",
                evidence=(
                    f"GET {http_p.url} returned HTTP {http_p.status_code} "
                    f"(Location: {http_p.headers.get('Location', 'none')})."
                ),
                remediation="Configure HTTP to return a 301 or 308 redirect pointing to the equivalent HTTPS URL.",
            )
        )

    # Security header checks on the primary responding endpoint.
    primary = _pick_primary_http_probe(http_scan)
    if primary is not None:
        csp_has_frame_ancestors = False
        for hdr_name, hdr_val in primary.present_security_headers.items():
            if hdr_name.lower() == "content-security-policy" and "frame-ancestors" in hdr_val.lower():
                csp_has_frame_ancestors = True

        for header in primary.missing_security_headers:
            sev, desc, remediation = _HEADER_GUIDANCE.get(
                header,
                (
                    Severity.LOW,
                    f"The security header {header} was not present in the HTTP response.",
                    f"Configure the server to include the {header} response header.",
                ),
            )
            if header == "X-Frame-Options" and csp_has_frame_ancestors:
                sev = Severity.INFORMATIONAL
                desc = (
                    "The response omits `X-Frame-Options`, although CSP `frame-ancestors` is present. "
                    "Legacy browsers may still rely on `X-Frame-Options`."
                )

            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Missing Security Header: {header}",
                    description=desc,
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    category="HTTP Security Headers",
                    evidence=f"Header '{header}' was absent from HTTP {primary.status_code} response at {primary.url}.",
                    remediation=remediation,
                )
            )

        for issue in primary.header_issues:
            if "frame-ancestors" in issue:
                # Already captured above as Informational X-Frame-Options nuance.
                continue
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Misconfigured HTTP Security Header",
                    description=issue,
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category="HTTP Security Headers",
                    evidence=f"Observed on {primary.url} (HTTP {primary.status_code}): {issue}",
                    remediation="Review and align the header directive with current browser security recommendations.",
                )
            )

    return findings


def _classify_tls(tls: TLSResult | None, counter: list[int]) -> list[Finding]:
    if tls is None or not tls.available:
        return []

    findings: list[Finding] = []
    endpoint = f"{tls.host}:{tls.port}"

    if not tls.verified:
        if tls.is_expired:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Expired TLS Certificate",
                    description=(
                        "The TLS certificate presented by the server failed verification because it has expired."
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=f"{endpoint}: {tls.error or 'Certificate expired'}",
                    remediation="Renew and install a valid TLS certificate immediately, and automate future renewals.",
                )
            )
        else:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="TLS Certificate Validation Failed",
                    description=(
                        "The server presented a TLS certificate that could not be verified against "
                        "the system trust store or target hostname (for example, self-signed, "
                        "incomplete chain, or hostname mismatch)."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=f"{endpoint}: {tls.error or 'Certificate verification failed'}",
                    remediation=(
                        "Install a certificate issued by a trusted Certificate Authority matching "
                        "the target hostname and include any required intermediate certificates."
                    ),
                )
            )
        return findings

    if tls.protocol_version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(
            Finding(
                id=_next_id(counter),
                title=f"Deprecated TLS Protocol Negotiated ({tls.protocol_version})",
                description=(
                    f"The server negotiated {tls.protocol_version}, which is deprecated due to "
                    "known cryptographic weaknesses."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category="TLS / Certificate",
                evidence=f"{endpoint} negotiated {tls.protocol_version} with cipher {tls.cipher_name}.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; allow only TLS 1.2 and TLS 1.3.",
            )
        )

    if tls.days_until_expiry is not None:
        if tls.days_until_expiry < 0:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Expired TLS Certificate",
                    description="The TLS certificate validity period has already ended.",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=f"{endpoint}: notAfter={tls.not_after} ({tls.days_until_expiry} days).",
                    remediation="Renew the TLS certificate immediately and configure automated renewal monitoring.",
                )
            )
        elif tls.days_until_expiry <= 14:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="TLS Certificate Expiring Soon (<= 14 Days)",
                    description=(
                        f"The TLS certificate will expire in {tls.days_until_expiry} day(s), "
                        "risking imminent service disruption or trust errors."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=f"{endpoint}: subject={tls.subject}; notAfter={tls.not_after} ({tls.days_until_expiry} days remaining).",
                    remediation="Renew the TLS certificate promptly and verify automated renewal jobs.",
                )
            )
        elif tls.days_until_expiry <= 30:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="TLS Certificate Expiring Within 30 Days",
                    description=(
                        f"The TLS certificate will expire in {tls.days_until_expiry} day(s)."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=f"{endpoint}: subject={tls.subject}; notAfter={tls.not_after} ({tls.days_until_expiry} days remaining).",
                    remediation="Schedule certificate renewal before expiration.",
                )
            )
        else:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title="Valid TLS Certificate Observed",
                    description=(
                        f"The server presented a trusted certificate using {tls.protocol_version} "
                        f"with {tls.days_until_expiry} day(s) remaining before expiry."
                    ),
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    category="TLS / Certificate",
                    evidence=(
                        f"{endpoint}: protocol={tls.protocol_version}, cipher={tls.cipher_name}, "
                        f"issuer={tls.issuer}, notAfter={tls.not_after}."
                    ),
                    remediation="No immediate action required; continue monitoring expiry dates.",
                )
            )

    return findings


def _classify_versions(
    observations: list[VersionObservation],
    counter: list[int],
) -> list[Finding]:
    findings: list[Finding] = []

    for obs in observations:
        evidence = f"Header '{obs.source_header}: {obs.raw_value}'."

        if obs.status == "eol_branch":
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Potentially Outdated Software (EOL Branch): {obs.product} {obs.version}",
                    description=(
                        f"{obs.note} No specific CVE is asserted because banner versions alone "
                        "cannot confirm vendor backports."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.POTENTIAL,
                    category="Software Version Check",
                    evidence=f"{evidence} Observed branch below reference {obs.reference_branch}.",
                    remediation=(
                        f"Confirm the installed package/patch level for {obs.product} and plan an "
                        f"upgrade to a supported release branch ({obs.reference_branch})."
                    ),
                )
            )
        elif obs.status == "legacy_branch":
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Potentially Outdated Software (Legacy Branch): {obs.product} {obs.version}",
                    description=(
                        f"{obs.note} No specific CVE is asserted because banner versions alone "
                        "cannot confirm vendor backports."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.POTENTIAL,
                    category="Software Version Check",
                    evidence=f"{evidence} Observed branch below reference {obs.reference_branch}.",
                    remediation=(
                        f"Review the lifecycle and patch level of {obs.product} and consider upgrading "
                        f"to a currently supported branch ({obs.reference_branch})."
                    ),
                )
            )
        elif obs.status == "version_disclosed":
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Software Version Disclosure: {obs.product} {obs.version}",
                    description=obs.note,
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category="Information Disclosure",
                    evidence=evidence,
                    remediation=(
                        f"Configure the server to suppress or minimize the '{obs.source_header}' header "
                        "in production responses."
                    ),
                )
            )
        else:
            findings.append(
                Finding(
                    id=_next_id(counter),
                    title=f"Server Product Header Disclosed: {obs.product}",
                    description=obs.note,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    category="Information Disclosure",
                    evidence=evidence,
                    remediation=(
                        f"Optionally remove or genericize the '{obs.source_header}' header if "
                        "minimizing fingerprinting surface is desired."
                    ),
                )
            )

    return findings


def classify_findings(
    target: TargetInfo,
    ports: list[PortResult],
    http_scan: HTTPScanResult | None,
    tls: TLSResult | None,
    version_observations: list[VersionObservation],
) -> list[Finding]:
    """Generate sorted, evidence-backed Finding objects from all scan modules."""
    counter = [0]
    findings: list[Finding] = []

    findings.extend(_classify_ports(ports, target, counter))
    findings.extend(_classify_http(http_scan, target, counter))
    findings.extend(_classify_tls(tls, counter))
    findings.extend(_classify_versions(version_observations, counter))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.id))
    return findings
