"""Katman, checksum ve paket modeli testleri."""

import unittest

from paketlab.checksum import checksum16
from paketlab.layers import (
    ARP,
    ICMP,
    IPv4,
    IPv6,
    TCP,
    UDP,
    Ether,
    Packet,
    ParseError,
    Raw,
    flags_to_int,
    flags_to_str,
)
from paketlab.utils import hexdump


def h(text):
    return bytes.fromhex("".join(text.split()))


class ChecksumTests(unittest.TestCase):
    def test_known_ipv4_header_checksum(self):
        # Klasik örnek başlık; checksum alanı b1e6.
        header = h("4500003c1c4640004006b1e6ac100a63ac100a0c")
        zeroed = header[:10] + b"\x00\x00" + header[12:]
        self.assertEqual(checksum16(zeroed), 0xB1E6)

    def test_odd_length_padding(self):
        self.assertEqual(checksum16(b"\x01"), checksum16(b"\x01\x00"))
        self.assertEqual(checksum16(b""), 0xFFFF)

    def test_checksum_folding(self):
        data = b"\xff" * 32
        self.assertEqual(checksum16(data), 0x0000)


class LayerBuildTests(unittest.TestCase):
    def test_ethernet_roundtrip(self):
        packet = Ether(dst="11:22:33:44:55:66", src="aa:bb:cc:dd:ee:ff", type=0x88B5) / Raw(data=b"x")
        raw = bytes(packet)
        self.assertEqual(len(raw), 15)
        parsed = Packet.parse(raw)
        self.assertEqual(parsed.get(Ether).dst, "11:22:33:44:55:66")
        self.assertEqual(parsed.get(Ether).src, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(bytes(parsed), raw)

    def test_type_inference(self):
        ether = Ether() / IPv4() / TCP()
        raw = bytes(ether)
        self.assertEqual(raw[12:14], b"\x08\x00")
        ip = Packet.parse(raw).get(IPv4)
        self.assertEqual(ip.protocol, 6)

    def test_arp_request_and_reply(self):
        request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1,
            sender_mac="aa:bb:cc:dd:ee:ff",
            sender_ip="192.168.1.10",
            target_mac="00:00:00:00:00:00",
            target_ip="192.168.1.1",
        )
        parsed = Packet.parse(bytes(request))
        arp = parsed.get(ARP)
        self.assertEqual(arp.op, 1)
        self.assertEqual(arp.target_ip, "192.168.1.1")
        self.assertIn("who-has 192.168.1.1", arp.summary())

        reply = Ether() / ARP(
            op=2,
            sender_mac="aa:bb:cc:dd:ee:01",
            sender_ip="192.168.1.1",
            target_mac="aa:bb:cc:dd:ee:ff",
            target_ip="192.168.1.10",
        )
        arp2 = Packet.parse(bytes(reply)).get(ARP)
        self.assertEqual(arp2.sender_mac, "aa:bb:cc:dd:ee:01")
        self.assertIn("is-at", arp2.summary())

    def test_ipv4_checksum_and_lengths(self):
        packet = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S")
        raw = bytes(packet)
        parsed = Packet.parse(raw)
        ip = parsed.get(IPv4)
        self.assertEqual(ip.total_length, len(raw) - 14)
        self.assertEqual(ip.version, 4)
        self.assertEqual(ip.ttl, 64)
        self.assertNotEqual(ip.checksum, 0)
        # Checksum doğrulaması: sıfırlanmış alan üzerinden yeniden hesapla.
        header = raw[14 : 14 + 20]
        zeroed = header[:10] + b"\x00\x00" + header[12:]
        self.assertEqual(checksum16(zeroed), ip.checksum)

    def test_ipv4_options_are_padded(self):
        ip = IPv4(src="10.0.0.1", dst="10.0.0.2", options=b"\x01\x02\x03")
        packet = Ether() / ip / UDP(sport=1, dport=2)
        raw = bytes(packet)
        self.assertEqual(raw[14], 0x46)  # ihl = 6 (24 bayt başlık)
        parsed = Packet.parse(raw).get(IPv4)
        self.assertEqual(parsed.options, b"\x01\x02\x03\x00")

    def test_tcp_flags(self):
        self.assertEqual(flags_to_int("SA"), 0x12)
        self.assertEqual(flags_to_int(0x02), 0x02)
        self.assertEqual(flags_to_str(0x12), "SA")
        self.assertEqual(flags_to_str(0), "")
        with self.assertRaises(Exception):
            flags_to_int("Z")

    def test_tcp_checksum_nonzero_and_sensitive_to_payload(self):
        base = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="PA") / Raw(data=b"hello")
        parsed = Packet.parse(bytes(base))
        first = parsed.get(TCP).checksum
        self.assertNotEqual(first, 0)
        base2 = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="PA") / Raw(data=b"hellp")
        second = Packet.parse(bytes(base2)).get(TCP).checksum
        self.assertNotEqual(first, second)

    def test_tcp_header_roundtrip(self):
        tcp = TCP(
            sport=5555,
            dport=443,
            seq=123456,
            ack=654321,
            flags="S",
            window=1024,
            options=b"\x02\x04\x05\xb4",
        )
        packet = Ether() / IPv4(src="1.2.3.4", dst="5.6.7.8") / tcp / Raw(data=b"data")
        parsed = Packet.parse(bytes(packet)).get(TCP)
        self.assertEqual(parsed.sport, 5555)
        self.assertEqual(parsed.dport, 443)
        self.assertEqual(parsed.flags_str, "S")
        self.assertEqual(parsed.options, b"\x02\x04\x05\xb4")
        self.assertEqual(parsed.seq, 123456)

    def test_udp_roundtrip(self):
        packet = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1000, dport=2000) / Raw(data=b"payload")
        parsed = Packet.parse(bytes(packet))
        udp = parsed.get(UDP)
        self.assertEqual(udp.length, 15)
        self.assertEqual(bytes(udp.payload), b"payload")
        self.assertNotEqual(udp.checksum, 0)

    def test_ipv6_roundtrip(self):
        packet = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=1234, dport=5678) / Raw(data=b"v6")
        raw = bytes(packet)
        parsed = Packet.parse(raw)
        self.assertEqual(parsed.get(IPv6).src, "2001:db8::1")
        self.assertEqual(parsed.get(IPv6).payload_length, 10)
        self.assertEqual(parsed.get(UDP).checksum != 0, True)
        self.assertEqual(bytes(parsed), raw)

    def test_icmp_echo_roundtrip(self):
        packet = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, id=7, seq=1) / Raw(data=b"pingdata")
        parsed = Packet.parse(bytes(packet))
        icmp = parsed.get(ICMP)
        self.assertEqual(icmp.type, 8)
        self.assertEqual(icmp.id, 7)
        self.assertEqual(bytes(icmp.payload), b"pingdata")
        self.assertIn("echo-request", icmp.summary())

    def test_parse_root_ipv4(self):
        raw_ip = bytes(IPv4(src="10.1.1.1", dst="10.1.1.2") / UDP(sport=1, dport=2) / Raw(data=b"x"))
        parsed = Packet.parse(raw_ip, root=IPv4)
        self.assertEqual(parsed.get(IPv4).src, "10.1.1.1")
        self.assertEqual(bytes(parsed), raw_ip)

    def test_non_deep_parse(self):
        raw = bytes(Ether() / IPv4() / TCP())
        parsed = Packet.parse(raw, deep=False)
        self.assertEqual(len(parsed), 2)  # Ether + Raw
        self.assertEqual(parsed.get(IPv4), None)

    def test_parse_errors(self):
        with self.assertRaises(ParseError):
            Packet.parse(b"\x00" * 10)
        with self.assertRaises(ParseError):
            Packet.parse(b"\x60" + b"\x00" * 30, root=IPv4)
        with self.assertRaises(ParseError):
            Packet.parse(h("45000014000040004006") + b"\x00" * 10, root=IPv4)  # kırpılmış
        with self.assertRaises(ParseError):
            tcp = h("04d2005000000000000000005000")  # data offset 5 ama 20 bayt yok
            Packet.parse(tcp + b"\x00" * 4, root=TCP)

    def test_packet_helpers(self):
        packet = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / UDP() / Raw(data=b"z")
        self.assertTrue(packet.haslayer(IPv4))
        self.assertFalse(packet.haslayer(TCP))
        self.assertIn("10.0.0.1 > 10.0.0.2", packet.summary())
        self.assertIn("IPv4", packet.show())
        self.assertEqual(len(packet), 4)
        self.assertEqual(packet[1].src, "10.0.0.1")
        with self.assertRaises(TypeError):
            Ether() / "x"

    def test_hexdump(self):
        text = hexdump(b"ABC\x00\xff")
        self.assertIn("41 42 43", text)
        self.assertIn("ABC", text)


if __name__ == "__main__":
    unittest.main()


class LayerEqualityTests(unittest.TestCase):
    def test_layer_equality(self):
        self.assertEqual(TCP(sport=1, dport=2), TCP(sport=1, dport=2))
        self.assertNotEqual(TCP(sport=1, dport=2), TCP(sport=1, dport=3))
        self.assertNotEqual(TCP(), UDP())
        self.assertEqual(Ether(), Ether())

    def test_packet_equality(self):
        first = Packet.parse(bytes(Ether() / IPv4() / TCP()))
        second = Packet.parse(bytes(Ether() / IPv4() / TCP()))
        self.assertEqual(first, second)

    def test_ipv4_flags_and_frag(self):
        packet = EthernetIpFragment()
        parsed = Packet.parse(bytes(packet)).get(IPv4)
        self.assertEqual(parsed.flags, 1)
        self.assertEqual(parsed.frag_offset, 100)
        self.assertEqual(parsed.identification, 4660)

    def test_invalid_mac_rejected_at_build(self):
        with self.assertRaises(Exception):
            bytes(Ether(src="not-a-mac") / IPv4())

    def test_ipv4_bad_ihl(self):
        with self.assertRaises(ParseError):
            Packet.parse(h("440000140000400040060000") + b"\x00" * 4, root=IPv4)

    def test_udp_length_validation(self):
        with self.assertRaises(ParseError):
            Packet.parse(h("04d2003500070000") + b"\x00" * 3, root=UDP)

    def test_tcp_summary_no_flags(self):
        tcp = TCP(sport=1, dport=2, flags=0)
        self.assertIn("[-]", tcp.summary())
        self.assertEqual(tcp.flags_str, "")

    def test_dns_guessed_from_udp_port_53_only_with_min_length(self):
        packet = Packet([Ether(), IPv4(), UDP(sport=1, dport=53), Raw(data=b"short")])
        parsed = Packet.parse(bytes(packet))
        self.assertEqual(parsed.get(__import__("paketlab.dns", fromlist=["DNS"]).DNS), None)


def EthernetIpFragment():
    return Ether() / IPv4(
        src="1.1.1.1", dst="2.2.2.2", flags=1, frag_offset=100, identification=4660
    ) / TCP()
