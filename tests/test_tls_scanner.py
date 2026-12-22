"""Unit tests for TLS certificate parsing and error handling."""

from __future__ import annotations

import ssl
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from vulnradar.tls_scanner import inspect_tls, parse_certificate_dict


class TestTLSScanner(unittest.TestCase):
    def test_parse_valid_certificate(self) -> None:
        cert = {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("organizationName", "Example CA"),), (("commonName", "Root CA"),)),
            "subjectAltName": (("DNS", "example.test"), ("DNS", "www.example.test")),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan 31 00:00:00 2027 GMT",
        }
        now = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)
        parsed = parse_certificate_dict(cert, now=now)
        self.assertEqual(parsed["subject"], "commonName=example.test")
        self.assertIn("organizationName=Example CA", parsed["issuer"])
        self.assertEqual(parsed["san"], ["DNS:example.test", "DNS:www.example.test"])
        self.assertFalse(parsed["is_expired"])
        self.assertEqual(parsed["days_until_expiry"], 40)

    def test_parse_expired_certificate(self) -> None:
        cert = {
            "subject": ((("commonName", "expired.test"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2024 GMT",
            "notAfter": "Jan  1 00:00:00 2025 GMT",
        }
        now = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)
        parsed = parse_certificate_dict(cert, now=now)
        self.assertTrue(parsed["is_expired"])
        self.assertLess(parsed["days_until_expiry"], 0)

    def test_inspect_tls_handles_cert_verification_error(self) -> None:
        err = ssl.SSLCertVerificationError(1, "certificate has expired")
        err.verify_message = "certificate has expired"
        with patch("vulnradar.tls_scanner.socket.create_connection", side_effect=err):
            result = inspect_tls("localhost", 443, timeout=1.0)
        self.assertTrue(result.available)
        self.assertFalse(result.verified)
        self.assertTrue(result.is_expired)
        self.assertIn("expired", (result.error or "").lower())

    def test_inspect_tls_handles_connection_refused(self) -> None:
        with patch(
            "vulnradar.tls_scanner.socket.create_connection",
            side_effect=ConnectionRefusedError(),
        ):
            result = inspect_tls("localhost", 443, timeout=1.0)
        self.assertFalse(result.available)
        self.assertIn("refused", (result.error or "").lower())


if __name__ == "__main__":
    unittest.main()
