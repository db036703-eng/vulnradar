"""Unit tests for the restricted common TCP port scanner."""

from __future__ import annotations

import socket
import unittest
from unittest.mock import MagicMock, patch

from vulnradar.models import TargetInfo
from vulnradar.port_scanner import scan_common_ports, scan_single_port
from vulnradar.validator import ValidationError


class TestPortScanner(unittest.TestCase):
    def test_rejects_port_not_in_common_list(self) -> None:
        with self.assertRaises(ValidationError):
            scan_single_port("127.0.0.1", 55555, timeout=0.5)

    def test_open_port_detected(self) -> None:
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        fake_sock.connect.return_value = None

        with patch("vulnradar.port_scanner.socket.socket", return_value=fake_sock):
            result = scan_single_port("127.0.0.1", 80, timeout=0.5)

        self.assertEqual(result.state, "open")
        self.assertEqual(result.service, "HTTP")

    def test_closed_port_detected(self) -> None:
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        fake_sock.connect.side_effect = ConnectionRefusedError()

        with patch("vulnradar.port_scanner.socket.socket", return_value=fake_sock):
            result = scan_single_port("127.0.0.1", 22, timeout=0.5)

        self.assertEqual(result.state, "closed")
        self.assertEqual(result.service, "SSH")

    def test_filtered_port_detected_on_timeout(self) -> None:
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        fake_sock.connect.side_effect = socket.timeout("timed out")

        with patch("vulnradar.port_scanner.socket.socket", return_value=fake_sock):
            result = scan_single_port("127.0.0.1", 443, timeout=0.5)

        self.assertEqual(result.state, "filtered")
        self.assertIn("timed out", result.detail.lower())

    def test_scan_common_ports_invokes_progress_callback(self) -> None:
        target = TargetInfo(
            original_input="127.0.0.1",
            host="127.0.0.1",
            resolved_ip="127.0.0.1",
            is_localhost=True,
        )
        calls: list[tuple[int, int, int]] = []

        def fake_scan(host: str, port: int, timeout: float = 1.5):
            from vulnradar.models import PortResult

            return PortResult(port=port, service="TEST", state="closed")

        def progress(idx: int, total: int, res) -> None:
            calls.append((idx, total, res.port))

        with patch("vulnradar.port_scanner.scan_single_port", side_effect=fake_scan):
            results = scan_common_ports(
                target, ports=[80, 443], timeout=0.5, progress_callback=progress
            )

        self.assertEqual(len(results), 2)
        self.assertEqual(calls, [(1, 2, 80), (2, 2, 443)])


if __name__ == "__main__":
    unittest.main()
