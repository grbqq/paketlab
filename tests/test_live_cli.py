"""Canlı yardımcılar ve CLI testleri (root gerektirmeyen yollar)."""

import contextlib
import io
import json
import os
import socket
import tempfile
import unittest
from unittest import mock

from paketlab.cli import analyze_pcap, main
from paketlab.layers import IPv4, TCP, Packet, Ether, Raw
from paketlab.live import (
    PrivilegeError,
    guess_os,
    have_privileges,
    parse_port_spec,
    syn_scan,
    tcp_connect_scan,
)
from paketlab.pcap import write_pcap


def capture(func, *args, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = func(*args, **kwargs)
    return code, out.getvalue()


class PortSpecTests(unittest.TestCase):
    def test_simple_and_ranges(self):
        self.assertEqual(parse_port_spec("22,80"), [22, 80])
        self.assertEqual(parse_port_spec("80,22,80"), [22, 80])
        self.assertEqual(parse_port_spec("100-102"), [100, 101, 102])
        self.assertEqual(parse_port_spec([1, 2]), [1, 2])

    def test_errors(self):
        for spec in ("", "0", "70000", "a-b", "1-x", "-"):
            with self.assertRaises(Exception):
                parse_port_spec(spec)


class PrivilegeTests(unittest.TestCase):
    def test_have_privileges_is_bool(self):
        self.assertIsInstance(have_privileges(), bool)

    def test_syn_scan_requires_root(self):
        if os.name == "nt" or have_privileges():
            self.skipTest("root ortamında yetki kapısı test edilemez")
        with self.assertRaises(PrivilegeError):
            syn_scan("127.0.0.1", [80])


class ConnectScanTests(unittest.TestCase):
    def test_open_and_closed_ports(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        open_port = listener.getsockname()[1]
        closed_port = open_port + 1 if open_port < 65000 else open_port - 1
        try:
            results = tcp_connect_scan("127.0.0.1", [open_port, closed_port], timeout=0.5, workers=4)
        finally:
            listener.close()
        states = {record["port"]: record["state"] for record in results}
        self.assertEqual(states[open_port], "open")
        self.assertEqual(states[closed_port], "closed")

    def test_resolution_error(self):
        with self.assertRaises(Exception):
            tcp_connect_scan("this-host-does-not-exist.invalid", [80], timeout=0.1)


class FingerprintTests(unittest.TestCase):
    def test_guess_os_unix(self):
        packet = Packet.parse(
            bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2", ttl=64) / TCP(flags="S", options=b"\x02\x04\x05\xb4"))
        )
        guess = guess_os(packet)
        self.assertIn("Unix", guess["os"])
        self.assertEqual(guess["mss"], 1460)
        self.assertEqual(guess["confidence"], "low")

    def test_guess_os_windows_ttl(self):
        packet = Packet.parse(bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2", ttl=128) / TCP(flags="S")))
        self.assertIn("Windows", guess_os(packet)["os"])

    def test_no_ip(self):
        packet = Packet([Ether()])
        self.assertEqual(guess_os(packet)["os"], "bilinmiyor")


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix="paketlab-cli-")

    def test_version(self):
        with self.assertRaises(SystemExit) as context:
            main(["--version"])
        self.assertEqual(context.exception.code, 0)

    def test_no_command_shows_help(self):
        code, output = capture(main, [])
        self.assertEqual(code, 2)
        self.assertIn("paketlab", output)

    def test_decode_hex(self):
        raw = bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S"))
        code, output = capture(main, ["decode", "--hex", raw.hex()])
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.1 > 10.0.0.2", output)
        self.assertIn("TCP", output)

    def test_decode_bad_hex(self):
        code, output = capture(main, ["decode", "--hex", "zz"])
        self.assertEqual(code, 1)
        self.assertIn("hata", output)

    def test_decode_json(self):
        raw = bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=443, flags="S"))
        code, output = capture(main, ["decode", "--hex", raw.hex(), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["length"], len(raw))
        self.assertTrue(any(layer["name"] == "TCP" for layer in payload["layers"]))

    def test_pcap_summary_and_flows(self):
        path = os.path.join(self.tempdir, "flows.pcap")
        packets = [
            bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80, seq=100, flags="S")),
            bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80, seq=101, flags="PA") / Raw(data=b"GET /")),
            bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80, seq=106, flags="PA") / Raw(data=b" HTTP/1.1")),
        ]
        write_pcap(path, [(float(index), data) for index, data in enumerate(packets)])
        code, output = capture(main, ["pcap", path, "--flows"])
        self.assertEqual(code, 0)
        self.assertIn("TCP akışları", output)
        self.assertIn("10.0.0.1:40000", output)

    def test_analyze_pcap_json(self):
        path = os.path.join(self.tempdir, "a.pcap")
        packets = [bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S"))]
        write_pcap(path, [(1.0, packets[0])])
        stats = analyze_pcap(path)
        self.assertEqual(stats["packets"], 1)
        self.assertEqual(stats["protocols"]["TCP"], 1)

    def test_detect_command(self):
        path = os.path.join(self.tempdir, "d.pcap")
        data = bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S"))
        write_pcap(path, [(float(index), data) for index in range(5)])
        code, output = capture(main, ["detect", path])
        self.assertEqual(code, 0)
        self.assertIn("uyarı", output)

    def test_pcap_missing_file(self):
        code, output = capture(main, ["pcap", "/nonexistent/x.pcap"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()


class LiveGuardTests(unittest.TestCase):
    def test_send_ip_requires_root(self):
        from paketlab.live import send_ip

        if os.name == "nt" or have_privileges():
            self.skipTest("root ortamında yetki kapısı test edilemez")
        with self.assertRaises(PrivilegeError):
            send_ip(b"\x45" + b"\x00" * 19)


class CliJsonTests(unittest.TestCase):
    def test_pcap_json(self):
        tempdir = tempfile.mkdtemp(prefix="paketlab-json-")
        path = os.path.join(tempdir, "a.pcap")
        raw = bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S"))
        write_pcap(path, [(1.0, raw)])
        code, output = capture(main, ["pcap", path, "--json", "--flows"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["packets"], 1)
        self.assertEqual(len(payload["flows"]), 1)

    def test_detect_json(self):
        tempdir = tempfile.mkdtemp(prefix="paketlab-json-")
        path = os.path.join(tempdir, "d.pcap")
        raw = bytes(Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S"))
        write_pcap(path, [(float(index), raw) for index in range(5)])
        code, output = capture(main, ["detect", path, "--json"])
        self.assertEqual(code, 0)
        self.assertIsInstance(json.loads(output), list)

    def test_decode_ip_root(self):
        raw = bytes(IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=443, flags="S"))
        code, output = capture(main, ["decode", "--hex", raw.hex(), "--root", "ip"])
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.1 > 10.0.0.2", output)
