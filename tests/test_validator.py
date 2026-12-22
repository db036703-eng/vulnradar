"""Unit tests for target, port, timeout, and authorization validation."""

from __future__ import annotations

import unittest

from vulnradar.models import COMMON_PORTS
from vulnradar.validator import (
    ValidationError,
    parse_ports_argument,
    validate_common_ports,
    validate_target,
    validate_timeout,
)


class TestValidator(unittest.TestCase):
    def test_localhost_allowed_without_authorized_flag(self) -> None:
        info = validate_target("localhost", resolve_dns=False)
        self.assertTrue(info.is_localhost)
        self.assertEqual(info.host, "localhost")
        self.assertEqual(info.http_port, 80)
        self.assertEqual(info.https_port, 443)

    def test_ipv4_and_ipv6_loopback_allowed(self) -> None:
        v4 = validate_target("127.0.0.1", resolve_dns=False)
        v6 = validate_target("::1", resolve_dns=False)
        self.assertTrue(v4.is_localhost)
        self.assertTrue(v6.is_localhost)

    def test_non_localhost_requires_authorized_flag(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            validate_target("example.com", authorized=False, resolve_dns=False)
        self.assertIn("--authorized", str(ctx.exception))

        info = validate_target("example.com", authorized=True, resolve_dns=False)
        self.assertFalse(info.is_localhost)
        self.assertEqual(info.host, "example.com")

    def test_url_parsing_extracts_scheme_and_port(self) -> None:
        info = validate_target("http://127.0.0.1:8080", resolve_dns=False)
        self.assertEqual(info.host, "127.0.0.1")
        self.assertEqual(info.http_port, 8080)
        self.assertEqual(info.explicit_scheme, "http")

        info_https = validate_target("https://localhost:8443", resolve_dns=False)
        self.assertEqual(info_https.https_port, 8443)
        self.assertEqual(info_https.explicit_scheme, "https")

    def test_rejects_cidr_ranges_wildcards_and_bad_chars(self) -> None:
        bad_targets = [
            "",
            "192.168.1.0/24",
            "127.0.0.1-10",
            "host1,host2",
            "localhost;whoami",
            "*.example.com",
            "ftp://localhost",
            "http://user:pass@localhost",
        ]
        for bad in bad_targets:
            with self.subTest(target=bad):
                with self.assertRaises(ValidationError):
                    validate_target(bad, authorized=True, resolve_dns=False)

    def test_validate_timeout_bounds(self) -> None:
        self.assertEqual(validate_timeout(1.5), 1.5)
        for bad in (0, -1, 10.1, "abc"):
            with self.subTest(timeout=bad):
                with self.assertRaises(ValidationError):
                    validate_timeout(bad)  # type: ignore[arg-type]

    def test_common_ports_restriction(self) -> None:
        self.assertEqual(validate_common_ports(None), sorted(COMMON_PORTS.keys()))
        self.assertEqual(parse_ports_argument("443, 80, 80"), [80, 443])

        with self.assertRaises(ValidationError):
            parse_ports_argument("80-90")
        with self.assertRaises(ValidationError):
            parse_ports_argument("12345")
        with self.assertRaises(ValidationError):
            validate_common_ports([9999])


if __name__ == "__main__":
    unittest.main()
