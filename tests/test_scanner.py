import tempfile
import unittest
from argparse import ArgumentTypeError
from pathlib import Path
from scanner import build_findings, parse_ports, parse_targets, risk_for_port, write_reports

class InputTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])
    def test_port_range(self):
        self.assertEqual(parse_ports("80-82"), [80, 81, 82])
    def test_invalid_ports_rejected(self):
        for value in ("0", "65536", "80-70", "1-300", ""):
            with self.subTest(value=value), self.assertRaises(ArgumentTypeError):
                parse_ports(value)
    def test_private_ip_allowed(self):
        self.assertEqual(parse_targets("192.168.1.10"), ["192.168.1.10"])
    def test_loopback_allowed(self):
        self.assertEqual(parse_targets("127.0.0.1"), ["127.0.0.1"])
    def test_public_ip_rejected(self):
        with self.assertRaises(ArgumentTypeError): parse_targets("8.8.8.8")
    def test_large_range_rejected(self):
        with self.assertRaises(ArgumentTypeError): parse_targets("10.0.0.0/8")
    def test_ipv6_rejected(self):
        with self.assertRaises(ArgumentTypeError): parse_targets("::1")

class AssessmentTests(unittest.TestCase):
    def test_telnet_port_review(self):
        self.assertEqual(risk_for_port(23)["severity"], "Review")
    def test_https_port_no_heuristic(self):
        self.assertIsNone(risk_for_port(443))
    def test_build_findings(self):
        item=build_findings([{"host":"127.0.0.1","port":23}])[0]
        self.assertEqual((item["host"],item["port"]),("127.0.0.1",23))
    def test_reports_written(self):
        report={"target":"127.0.0.1","engine":"python","created_utc":"2026-12-17T00:00:00Z",
          "open_services":[{"host":"127.0.0.1","port":8080,"protocol":"tcp","state":"open",
          "service":"http-alt","product":None,"version":None,"response_ms":1.2}],
          "findings":[],"limitations":[]}
        with tempfile.TemporaryDirectory() as tmp:
            paths=write_reports(report,Path(tmp))
            self.assertEqual(len(paths),3)
            for path in paths:
                self.assertTrue(path.exists())
                self.assertGreater(path.stat().st_size,0)
            self.assertIn("127.0.0.1",paths[2].read_text(encoding="utf-8"))

if __name__ == "__main__": unittest.main()
