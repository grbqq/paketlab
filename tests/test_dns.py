"""DNS üretme/ayrıştırma testleri."""

import unittest

from paketlab.dns import DNS, DNS_TYPES, int_to_type, type_to_int
from paketlab.layers import IPv4, Packet, UDP, Ether, ParseError


def h(text):
    return bytes.fromhex("".join(text.split()))


class DNSBuildTests(unittest.TestCase):
    def test_query_wire_format(self):
        query = DNS.query("example.com", "A", qid=0x1234)
        expected = h(
            "1234 0100 0001 0000 0000 0000"
            "07 6578616d706c65 03 636f6d 00"
            "0001 0001"
        )
        self.assertEqual(bytes(query), expected)

    def test_query_parse(self):
        raw = bytes(DNS.query("example.com", "A", qid=0x1234))
        dns = Packet.parse(raw, root=DNSParserRoot).get(DNS)
        self.assertEqual(dns.id, 0x1234)
        self.assertEqual(dns.qr, 0)
        self.assertEqual(dns.questions[0]["name"], "example.com")
        self.assertEqual(dns.questions[0]["qtype"], 1)
        self.assertIn("query", dns.summary())

    def test_spoof_a_response(self):
        query = DNS.query("bank.example", "A", qid=7)
        response = DNS.spoof_a(query, "10.0.0.66", ttl=0)
        parsed = Packet.parse(bytes(response), root=DNSParserRoot).get(DNS)
        self.assertEqual(parsed.qr, 1)
        self.assertEqual(parsed.answers[0]["rdata"], "10.0.0.66")
        self.assertEqual(parsed.answers[0]["ttl"], 0)
        self.assertEqual(parsed.id, 7)

    def test_compression_pointer_parse(self):
        # Cevaplardaki ad, soruya c00c işaretçisiyle bağlanır.
        raw = h(
            "1234 8180 0001 0001 0000 0000"
            "07 6578616d706c65 03 636f6d 00 0001 0001"
            "c00c 0001 0001 0000003c 0004 5db8d822"
        )
        dns = Packet.parse(raw, root=DNSParserRoot).get(DNS)
        self.assertEqual(dns.answers[0]["name"], "example.com")
        self.assertEqual(dns.answers[0]["rdata"], "93.184.216.34")
        self.assertEqual(dns.rcode, 0)

    def test_pointer_loop_rejected(self):
        raw = h("0000 0100 0001 0000 0000 0000") + h("c00c") + b"\x00" * 4
        with self.assertRaises(ParseError):
            Packet.parse(raw, root=DNSParserRoot)

    def test_mx_and_txt_and_cname_and_soa(self):
        query = DNS.query("example.com", "MX", qid=1)
        response = DNS.response(
            query,
            answers=[
                {"name": "example.com", "type": 15, "class": 1, "ttl": 60, "rdata": {"preference": 10, "exchange": "mail.example.com"}},
                {"name": "example.com", "type": 16, "class": 1, "ttl": 60, "rdata": [b"v=spf1", b"-all"]},
                {"name": "www.example.com", "type": 5, "class": 1, "ttl": 60, "rdata": "example.com"},
                {
                    "name": "example.com",
                    "type": 6,
                    "class": 1,
                    "ttl": 60,
                    "rdata": {
                        "mname": "ns1.example.com",
                        "rname": "admin.example.com",
                        "serial": 2026,
                        "refresh": 3600,
                        "retry": 600,
                        "expire": 86400,
                        "minimum": 300,
                    },
                },
            ],
        )
        parsed = Packet.parse(bytes(response), root=DNSParserRoot).get(DNS)
        mx, txt, cname, soa = parsed.answers
        self.assertEqual(mx["rdata"], {"preference": 10, "exchange": "mail.example.com"})
        self.assertEqual(txt["rdata"], [b"v=spf1", b"-all"])
        self.assertEqual(cname["rdata"], "example.com")
        self.assertEqual(soa["rdata"]["serial"], 2026)

    def test_aaaa_answer(self):
        query = DNS.query("example.com", "AAAA", qid=9)
        response = DNS.response(
            query,
            answers=[
                {"name": "example.com", "type": 28, "class": 1, "ttl": 60, "rdata": "2001:db8::1"}
            ],
        )
        parsed = Packet.parse(bytes(response), root=DNSParserRoot).get(DNS)
        self.assertEqual(parsed.answers[0]["rdata"], "2001:db8::1")

    def test_type_helpers(self):
        self.assertEqual(type_to_int("AAAA"), 28)
        self.assertEqual(type_to_int("TYPE1234"), 1234)
        self.assertEqual(type_to_int(15), 15)
        self.assertEqual(int_to_type(28), "AAAA")
        self.assertEqual(int_to_type(999), "TYPE999")
        with self.assertRaises(Exception):
            type_to_int("NOPE")

    def test_nested_in_udp(self):
        query = DNS.query("example.com", "A", qid=2)
        packet = Ether() / IPv4(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=5555, dport=53) / query
        parsed = Packet.parse(bytes(packet))
        self.assertEqual(parsed.get(DNS).questions[0]["name"], "example.com")
        self.assertIn("query", parsed.get(DNS).summary())

    def test_empty_root_name(self):
        query = DNS.query(".", "NS", qid=5)
        parsed = Packet.parse(bytes(query), root=DNSParserRoot).get(DNS)
        self.assertEqual(parsed.questions[0]["name"], "")


class DNSParserRoot(DNS):
    """Testlerde DNS'i doğrudan kök katman olarak ayrıştırmak için."""


if __name__ == "__main__":
    unittest.main()
