"""Unit tests for HTTP/HTTPS security header and availability scanning."""

from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vulnradar.http_scanner import _analyze_security_headers, probe_http_endpoint


class _MockSecurityHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.send_header("Server", "Apache/2.2.15 (Unix)")
            self.send_header("X-Powered-By", "PHP/7.4.33")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Silence test server output.
        return


class TestHTTPScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockSecurityHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_probe_real_local_http_server(self) -> None:
        result = probe_http_endpoint("http", "127.0.0.1", self.port, timeout=2.0)
        self.assertTrue(result.available)
        self.assertEqual(result.status_code, 200)
        self.assertIn("X-Content-Type-Options", result.present_security_headers)
        self.assertIn("Content-Security-Policy", result.missing_security_headers)
        self.assertIn("X-Frame-Options", result.missing_security_headers)
        self.assertIn("Referrer-Policy", result.missing_security_headers)
        # HSTS is only evaluated on HTTPS.
        self.assertNotIn("Strict-Transport-Security", result.missing_security_headers)
        self.assertIn("Server", result.version_headers)
        self.assertIn("X-Powered-By", result.version_headers)

    def test_analyze_https_headers_detects_missing_hsts_and_misconfig(self) -> None:
        headers = {
            "X-Content-Type-Options": "wrong",
            "X-Frame-Options": "INVALID_VALUE",
            "Content-Security-Policy": "default-src 'self'",
            "Referrer-Policy": "no-referrer",
        }
        present, missing, issues = _analyze_security_headers("https", headers)
        self.assertIn("Strict-Transport-Security", missing)
        self.assertIn("Content-Security-Policy", present)
        self.assertEqual(len(issues), 2)

    def test_probe_unavailable_port_handles_connection_error(self) -> None:
        # Ask OS for an unused port by binding and closing a socket.
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp:
            tmp.bind(("127.0.0.1", 0))
            closed_port = tmp.getsockname()[1]

        result = probe_http_endpoint("http", "127.0.0.1", closed_port, timeout=1.0)
        self.assertFalse(result.available)
        self.assertIsNotNone(result.error)


if __name__ == "__main__":
    unittest.main()
