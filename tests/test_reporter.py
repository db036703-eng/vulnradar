"""Unit tests for JSON and HTML report generation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from vulnradar.models import (
    AUTHORIZATION_WARNING,
    Confidence,
    Finding,
    PortResult,
    ScanResult,
    Severity,
    TargetInfo,
    VersionObservation,
)
from vulnradar.reporter import generate_html_report, generate_json_report, render_html_report


class TestReporter(unittest.TestCase):
    def _sample_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="VulnRadar",
            scanner_version="1.0.0",
            started_at="2026-12-22T04:00:00+00:00",
            finished_at="2026-12-22T04:00:02+00:00",
            target=TargetInfo(
                original_input="127.0.0.1",
                host="127.0.0.1",
                resolved_ip="127.0.0.1",
                is_localhost=True,
            ),
            timeout=1.5,
            authorization_notice=AUTHORIZATION_WARNING,
            authorized_flag_used=False,
            ports=[PortResult(port=80, service="HTTP", state="open", detail="Accepted")],
            version_observations=[
                VersionObservation(
                    source_header="Server",
                    raw_value="<script>alert(1)</script>",
                    product="custom",
                    version=None,
                    status="product_only",
                    confidence=Confidence.CONFIRMED,
                    note="Test escaping",
                )
            ],
            findings=[
                Finding(
                    id="VR-001",
                    title="Missing Security Header: Content-Security-Policy",
                    description="CSP missing.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="HTTP Security Headers",
                    evidence="Header absent on <script>test</script>",
                    remediation="Add Content-Security-Policy header.",
                )
            ],
        )

    def test_json_report_structure(self) -> None:
        result = self._sample_result()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "report.json"
            generate_json_report(result, out_path)
            data = json.loads(out_path.read_text(encoding="utf-8"))

        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["summary"]["severity_counts"]["Medium"], 1)
        self.assertEqual(data["findings"][0]["id"], "VR-001")
        self.assertEqual(data["port_scan"][0]["port"], 80)

    def test_html_report_escapes_untrusted_values(self) -> None:
        result = self._sample_result()
        markup = render_html_report(result)
        self.assertIn("VulnRadar", markup)
        self.assertIn("VR-001", markup)
        self.assertNotIn("<script>alert(1)</script>", markup)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", markup)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "report.html"
            generate_html_report(result, out_path)
            self.assertTrue(out_path.exists())


if __name__ == "__main__":
    unittest.main()
