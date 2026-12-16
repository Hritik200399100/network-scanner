import unittest
from argparse import ArgumentTypeError
from scanner import parse_ports, parse_targets

class InputTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(parse_ports("80-82"), [80, 81, 82])

    def test_bad_port(self):
        with self.assertRaises(ArgumentTypeError):
            parse_ports("0")

    def test_private_ip(self):
        self.assertEqual(parse_targets("192.168.1.10"), ["192.168.1.10"])

    def test_public_ip_rejected(self):
        with self.assertRaises(ArgumentTypeError):
            parse_targets("8.8.8.8")

    def test_large_range_rejected(self):
        with self.assertRaises(ArgumentTypeError):
            parse_targets("10.0.0.0/8")

if __name__ == "__main__":
    unittest.main()
