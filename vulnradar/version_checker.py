"""Software version extraction and conservative lifecycle checks.

This module intentionally does NOT invent CVEs or vulnerability IDs. It only
identifies exposed version strings from HTTP response headers and flags
branches that are widely documented as End-of-Life (EOL) or legacy, marking
those checks as 'Potential Risk' because Linux distributions and vendors may
backport security patches without altering the banner version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from vulnradar.models import Confidence, HTTPScanResult, VersionObservation

# Regex matching "Product/1.2.3" style tokens inside HTTP disclosure headers.
_PRODUCT_VERSION_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9._-]{1,40})\s*/\s*(\d+(?:\.\d+){0,3})"
)

# Standalone product names worth noting even when no numeric version is shown.
_KNOWN_PRODUCT_KEYWORDS: tuple[str, ...] = (
    "apache",
    "nginx",
    "microsoft-iis",
    "caddy",
    "cloudflare",
    "gunicorn",
    "uvicorn",
    "werkzeug",
    "php",
    "express",
    "asp.net",
    "jetty",
    "tomcat",
    "simplehttp",
    "basehttp",
    "python",
    "openssl",
)


@dataclass(frozen=True)
class BranchRule:
    """Conservative lifecycle baseline for a software product."""

    display_name: str
    min_supported: tuple[int, ...]
    status: str  # "eol_branch" or "legacy_branch"
    reference_label: str
    guidance: str


# Conservative branch baselines (no fabricated CVEs).
BRANCH_RULES: dict[str, BranchRule] = {
    "apache": BranchRule(
        display_name="Apache HTTP Server",
        min_supported=(2, 4),
        status="eol_branch",
        reference_label="2.4.x",
        guidance=(
            "Upstream Apache HTTP Server branches prior to 2.4.x are End-of-Life. "
            "Verify whether this host runs a supported release or vendor-maintained backport."
        ),
    ),
    "nginx": BranchRule(
        display_name="nginx",
        min_supported=(1, 24),
        status="legacy_branch",
        reference_label="1.24+",
        guidance=(
            "Older nginx branches (< 1.24) are superseded upstream. "
            "Confirm whether your operating system package applies backported security fixes."
        ),
    ),
    "php": BranchRule(
        display_name="PHP",
        min_supported=(8, 2),
        status="eol_branch",
        reference_label="8.2+",
        guidance=(
            "PHP branches prior to 8.2 have reached upstream End-of-Life. "
            "Check your vendor support status and plan an upgrade to a supported PHP branch."
        ),
    ),
    "python": BranchRule(
        display_name="Python",
        min_supported=(3, 9),
        status="eol_branch",
        reference_label="3.9+",
        guidance=(
            "Python branches prior to 3.9 have reached upstream End-of-Life. "
            "Verify runtime support and avoid exposing Python development servers directly."
        ),
    ),
    "openssl": BranchRule(
        display_name="OpenSSL",
        min_supported=(3, 0),
        status="eol_branch",
        reference_label="3.0+",
        guidance=(
            "OpenSSL 1.x branches have reached upstream End-of-Life. "
            "Verify whether vendor-extended security support is active."
        ),
    ),
    "microsoft-iis": BranchRule(
        display_name="Microsoft IIS",
        min_supported=(10, 0),
        status="legacy_branch",
        reference_label="10.0+",
        guidance=(
            "IIS versions earlier than 10.0 are tied to older Windows Server releases. "
            "Confirm the underlying OS lifecycle and patch status."
        ),
    ),
}

_DEV_SERVER_PRODUCTS = {"simplehttp", "basehttp", "werkzeug"}


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    """Convert a dotted numeric version string into a tuple of ints."""
    parts = version.split(".")
    if not parts or any(not p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def _compare_versions(actual: tuple[int, ...], baseline: tuple[int, ...]) -> int:
    """Compare two version tuples, padding shorter tuples with zeros."""
    max_len = max(len(actual), len(baseline))
    padded_a = actual + (0,) * (max_len - len(actual))
    padded_b = baseline + (0,) * (max_len - len(baseline))
    if padded_a < padded_b:
        return -1
    if padded_a > padded_b:
        return 1
    return 0


def evaluate_version_header(header_name: str, raw_value: str) -> list[VersionObservation]:
    """Parse a single disclosure header and evaluate any exposed product versions."""
    observations: list[VersionObservation] = []
    matches = _PRODUCT_VERSION_RE.findall(raw_value)

    if matches:
        for product_raw, version in matches:
            key = product_raw.lower()
            parsed = _parse_version_tuple(version)
            rule = BRANCH_RULES.get(key)

            if rule and parsed is not None and _compare_versions(parsed, rule.min_supported) < 0:
                observations.append(
                    VersionObservation(
                        source_header=header_name,
                        raw_value=raw_value,
                        product=rule.display_name,
                        version=version,
                        status=rule.status,
                        confidence=Confidence.POTENTIAL,
                        reference_branch=rule.reference_label,
                        note=rule.guidance,
                    )
                )
            elif key in _DEV_SERVER_PRODUCTS:
                observations.append(
                    VersionObservation(
                        source_header=header_name,
                        raw_value=raw_value,
                        product=product_raw,
                        version=version,
                        status="version_disclosed",
                        confidence=Confidence.CONFIRMED,
                        note=(
                            "Header discloses a development-oriented HTTP server version. "
                            "Development servers are generally not intended for production exposure."
                        ),
                    )
                )
            else:
                observations.append(
                    VersionObservation(
                        source_header=header_name,
                        raw_value=raw_value,
                        product=rule.display_name if rule else product_raw,
                        version=version,
                        status="version_disclosed",
                        confidence=Confidence.CONFIRMED,
                        note=(
                            "Version number is exposed in an HTTP response header. "
                            "No outdated-branch claim is made without matching EOL evidence."
                        ),
                    )
                )
        return observations

    # No numeric version parsed; note product name if recognizable.
    lower_val = raw_value.lower()
    matched_kw = next((kw for kw in _KNOWN_PRODUCT_KEYWORDS if kw in lower_val), None)
    product_label = matched_kw if matched_kw else raw_value.strip()
    observations.append(
        VersionObservation(
            source_header=header_name,
            raw_value=raw_value,
            product=product_label,
            version=None,
            status="product_only",
            confidence=Confidence.CONFIRMED,
            note="Product identifier exposed without a numeric version string.",
        )
    )
    return observations


def analyze_versions_from_http(http_scan: HTTPScanResult | None) -> list[VersionObservation]:
    """Collect deduplicated software version observations across HTTP/HTTPS responses."""
    if http_scan is None:
        return []

    observations: list[VersionObservation] = []
    seen: set[tuple[str, str, str | None]] = set()

    for probe in (http_scan.https, http_scan.http):
        if probe is None or not probe.available:
            continue
        for header_name, raw_value in probe.version_headers.items():
            for obs in evaluate_version_header(header_name, raw_value):
                dedup_key = (obs.source_header.lower(), obs.product.lower(), obs.version)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    observations.append(obs)

    return observations
