import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import port_scanner  # noqa: E402


class ParsePortsTests(unittest.TestCase):
    def test_common_keyword(self):
        self.assertEqual(port_scanner.parse_ports("common"), list(port_scanner.COMMON_PORTS))

    def test_list_and_ranges(self):
        self.assertEqual(port_scanner.parse_ports("443, 22, 8000-8002, 80"), [22, 80, 443, 8000, 8001, 8002])

    def test_duplicates_removed(self):
        self.assertEqual(port_scanner.parse_ports("80,80,80-82"), [80, 81, 82])

    def test_invalid_specs(self):
        for bad in ["", "   ", "abc", "0", "70000", "90-80", "80-", "-80", "1,,x"]:
            with self.assertRaises(ValueError, msg=bad):
                port_scanner.parse_ports(bad)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            while True:
                conn, _ = self.server.accept()
                conn.close()
        except OSError:
            pass

    def tearDown(self):
        self.server.close()

    def test_open_port_detected(self):
        res = port_scanner.scan_port("127.0.0.1", self.port, timeout=1.0)
        self.assertEqual(res.state, "open")
        self.assertEqual(res.port, self.port)
        self.assertTrue(res.service)

    def test_closed_port_is_not_open(self):
        tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp.bind(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]
        tmp.close()
        res = port_scanner.scan_port("127.0.0.1", closed_port, timeout=1.0)
        self.assertIn(res.state, ("closed", "filtered"))

    def test_scan_target_sorted_and_finds_open(self):
        results = port_scanner.scan_target("127.0.0.1", [self.port, 1], threads=4, timeout=1.0)
        self.assertEqual([r.port for r in results], sorted([self.port, 1]))
        open_ports = [r.port for r in results if r.state == "open"]
        self.assertIn(self.port, open_ports)

    def test_resolve_invalid_host(self):
        with self.assertRaises(ValueError):
            port_scanner.resolve_target("this-host-does-not-exist.invalid")

    def test_resolve_ip(self):
        name, ip = port_scanner.resolve_target("127.0.0.1")
        self.assertEqual((name, ip), ("127.0.0.1", "127.0.0.1"))

    def test_main_with_local_target_and_json(self):
        out = tempfile.mktemp(suffix=".json")
        try:
            rc = port_scanner.main(["127.0.0.1", "-p", str(self.port), "-t", "2", "--timeout", "1.0", "--json", out])
            self.assertEqual(rc, 0)
            data = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertEqual(data["target"], "127.0.0.1")
            self.assertIn(self.port, [p["port"] for p in data["ports"] if p["state"] == "open"])
        finally:
            if os.path.exists(out):
                os.remove(out)


class OutputTests(unittest.TestCase):
    def test_format_hides_closed_by_default(self):
        results = [
            port_scanner.PortResult(22, "open", "ssh"),
            port_scanner.PortResult(23, "closed", "telnet"),
        ]
        out = port_scanner.format_results("demo.local", "203.0.113.10", results, 0.5)
        self.assertIn("22", out)
        self.assertIn("ssh", out)
        self.assertIn("open: 1", out)
        self.assertNotIn("telnet", out)

        verbose = port_scanner.format_results("demo.local", "203.0.113.10", results, 0.5, show_closed=True)
        self.assertIn("telnet", verbose)
        self.assertIn("closed", verbose)

    def test_format_no_open_ports(self):
        out = port_scanner.format_results("demo.local", "203.0.113.10", [port_scanner.PortResult(80, "filtered", "http")], 0.1)
        self.assertIn("No open ports found.", out)
        self.assertIn("open: 0", out)


if __name__ == "__main__":
    unittest.main()
