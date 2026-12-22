"""Unit tests for vulnerability classification and severity mapping."""

from __future__ import annotations

import unittest

from vulnradar.classifier import classify_findings
from vulnradar.models import (
    Confidence,
    HTTPProbeResult,
    HTTPScanResult,
    PortResult,
    Severity,
    TLSResult,
    TargetInfo,
    VersionObservation,
)


class TestClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.remote_target = TargetInfo(
            original_input="example.test",
            host="example.test",
            resolved_ip="93.184.216.34",
            is_localhost=False,
        )
        self.local_target = TargetInfo(
            original_input="127.0.0.1",
            host="127.0.0.1",
            resolved_ip="127.0.0.1",
            is_localhost=True,
        )

    def test_expired_tls_is_critical_confirmed(self) -> None:
        tls = TLSResult(
            host="example.test",
            port=443,
            available=True,
            verified=False,
            is_expired=True,
            error="Certificate verification failed: certificate has expired",
        )
        findings = classify_findings(self.remote_target, [], None, tls, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertEqual(findings[0].confidence, Confidence.CONFIRMED)

    def test_exposed_db_port_differs_between_remote_and_local(self) -> None:
        ports = [PortResult(port=6379, service="Redis", state="open")]
        remote_findings = classify_findings(self.remote_target, ports, None, None, [])
        local_findings = classify_findings(self.local_target, ports, None, None, [])

        self.assertEqual(remote_findings[0].severity, Severity.HIGH)
        self.assertEqual(remote_findings[0].confidence, Confidence.POTENTIAL)
        self.assertEqual(local_findings[0].severity, Severity.INFORMATIONAL)

    def test_missing_headers_and_no_https_generate_evidence_backed_findings(self) -> None:
        http_probe = HTTPProbeResult(
            scheme="http",
            url="http://example.test/",
            available=True,
            status_code=200,
            missing_security_headers=["Content-Security-Policy", "X-Content-Type-Options"],
        )
        https_probe = HTTPProbeResult(
            scheme="https",
            url="https://example.test/",
            available=False,
            error="Connection refused",
        )
        web = HTTPScanResult(http=http_probe, https=https_probe, uses_https=False)
        findings = classify_findings(self.remote_target, [], web, None, [])

        titles = [f.title for f in findings]
        self.assertIn("HTTPS Not Available on Target Web Service", titles)
        self.assertIn("Missing Security Header: Content-Security-Policy", titles)
        self.assertIn("Missing Security Header: X-Content-Type-Options", titles)
        for finding in findings:
            self.assertTrue(finding.evidence)
            self.assertTrue(finding.remediation)

    def test_eol_version_does_not_claim_fake_cve(self) -> None:
        obs = [
            VersionObservation(
                source_header="Server",
                raw_value="Apache/2.2.15",
                product="Apache HTTP Server",
                version="2.2.15",
                status="eol_branch",
                confidence=Confidence.POTENTIAL,
                note="Upstream Apache HTTP Server branches prior to 2.4.x are End-of-Life.",
                reference_branch="2.4.x",
            )
        ]
        findings = classify_findings(self.remote_target, [], None, None, obs)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].confidence, Confidence.POTENTIAL)
        self.assertNotIn("CVE-", findings[0].description)


if __name__ == "__main__":
    unittest.main()
