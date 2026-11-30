"""Yardımcı dönüşüm testleri."""

import unittest

from paketlab.utils import (
    PacketError,
    bytes_to_ipv4,
    bytes_to_ipv6,
    bytes_to_mac,
    hexdump,
    ip_to_bytes,
    ipv4_to_bytes,
    ipv6_to_bytes,
    mac_to_bytes,
)


class AddressConversionTests(unittest.TestCase):
    def test_mac_roundtrip(self):
        self.assertEqual(mac_to_bytes("aa:bb:cc:00:11:22"), bytes.fromhex("aabbcc001122"))
        self.assertEqual(bytes_to_mac(bytes.fromhex("aabbcc001122")), "aa:bb:cc:00:11:22")
        self.assertEqual(mac_to_bytes(b"\x00" * 6), b"\x00" * 6)

    def test_mac_errors(self):
        for value in ("aa:bb:cc:dd:ee", "gg:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff", 123, b"\x00" * 5):
            with self.assertRaises(PacketError):
                mac_to_bytes(value)

    def test_ipv4_roundtrip(self):
        packed = ipv4_to_bytes("192.168.1.1")
        self.assertEqual(packed, b"\xc0\xa8\x01\x01")
        self.assertEqual(bytes_to_ipv4(packed), "192.168.1.1")
        self.assertEqual(ipv4_to_bytes(packed), packed)

    def test_ipv4_errors(self):
        for value in ("999.1.1.1", "abc", "1.2.3", b"\x00" * 3):
            with self.assertRaises(PacketError):
                ipv4_to_bytes(value)

    def test_ipv6_roundtrip(self):
        packed = ipv6_to_bytes("2001:db8::1")
        self.assertEqual(len(packed), 16)
        self.assertEqual(bytes_to_ipv6(packed), "2001:db8::1")

    def test_ipv6_errors(self):
        for value in ("2001:db8::zz", "2001:db8::1::2", b"\x00" * 15):
            with self.assertRaises(PacketError):
                ipv6_to_bytes(value)

    def test_ip_to_bytes_dispatch(self):
        self.assertEqual(len(ip_to_bytes("10.0.0.1")), 4)
        self.assertEqual(len(ip_to_bytes("::1")), 16)
        with self.assertRaises(PacketError):
            ip_to_bytes("nope")

    def test_hexdump_layout(self):
        text = hexdump(b"hello world", width=8)
        lines = text.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("0000"))
        self.assertIn("hello", lines[0].replace(" ", ""))


if __name__ == "__main__":
    unittest.main()
