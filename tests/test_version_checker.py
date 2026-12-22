"""Unit tests for software version extraction and lifecycle checks."""

from __future__ import annotations

import unittest

from vulnradar.models import Confidence
from vulnradar.version_checker import evaluate_version_header


class TestVersionChecker(unittest.TestCase):
    def test_detects_eol_branch_as_potential_risk(self) -> None:
        obs = evaluate_version_header("Server", "Apache/2.2.15 (CentOS) OpenSSL/1.0.1e")
        self.assertEqual(len(obs), 2)
        apache = next(o for o in obs if "Apache" in o.product)
        openssl = next(o for o in obs if "OpenSSL" in o.product)
        self.assertEqual(apache.status, "eol_branch")
        self.assertEqual(apache.confidence, Confidence.POTENTIAL)
        self.assertEqual(openssl.status, "eol_branch")
        self.assertEqual(openssl.confidence, Confidence.POTENTIAL)

    def test_supported_branch_only_reports_disclosure(self) -> None:
        obs = evaluate_version_header("X-Powered-By", "PHP/8.3.10")
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].status, "version_disclosed")
        self.assertEqual(obs[0].confidence, Confidence.CONFIRMED)

    def test_legacy_nginx_flagged_as_potential_risk(self) -> None:
        obs = evaluate_version_header("Server", "nginx/1.18.0")
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].status, "legacy_branch")
        self.assertEqual(obs[0].confidence, Confidence.POTENTIAL)

    def test_product_only_header_without_version(self) -> None:
        obs = evaluate_version_header("Server", "cloudflare")
        self.assertEqual(len(obs), 1)
        self.assertIsNone(obs[0].version)
        self.assertEqual(obs[0].status, "product_only")
        self.assertEqual(obs[0].confidence, Confidence.CONFIRMED)


if __name__ == "__main__":
    unittest.main()
