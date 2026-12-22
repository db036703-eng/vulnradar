"""Unit and lightweight integration tests for the VulnRadar CLI."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vulnradar.cli import main


class _LocalTestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "nginx/1.20.2")
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


class TestCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalTestHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_list_ports_exits_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--list-ports"])
        self.assertEqual(code, 0)
        self.assertIn("80/tcp", buf.getvalue())
        self.assertIn("443/tcp", buf.getvalue())

    def test_non_localhost_without_authorized_fails(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["example.com"])
        self.assertEqual(code, 2)
        self.assertIn("--authorized", err.getvalue())

    def test_end_to_end_localhost_web_scan_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = Path(tmpdir) / "out.json"
            html_path = Path(tmpdir) / "out.html"
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    [
                        f"http://127.0.0.1:{self.port}",
                        "--skip-ports",
                        "--https-port",
                        "443",
                        "--timeout",
                        "1.0",
                        "--export-json",
                        str(json_path),
                        "--export-html",
                        str(html_path),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(json_path.exists())
            self.assertTrue(html_path.exists())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(report["summary"]["total_findings"], 4)
            self.assertIn("Content-Security-Policy", html_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
