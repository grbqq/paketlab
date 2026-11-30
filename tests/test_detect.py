"""Saldırı tespit kuralları testleri."""

import unittest

from paketlab.detect import (
    ArpSpoofDetector,
    DnsTunnelDetector,
    PortScanDetector,
    SynFloodDetector,
    run_detectors,
)
from paketlab.dns import DNS
from paketlab.layers import ARP, IPv4, TCP, UDP, Packet, Ether


def arp_packet(sender_mac, sender_ip, target_ip="192.168.1.1", op=2):
    return Packet([Ether(), ARP(op=op, sender_mac=sender_mac, sender_ip=sender_ip, target_ip=target_ip)])


def tcp_packet(src="10.0.0.5", dst="10.0.0.9", dport=80, flags="S"):
    return Packet([Ether(), IPv4(src=src, dst=dst), TCP(sport=40000, dport=dport, flags=flags)])


def dns_packet(name, src="10.0.0.5"):
    query = DNS.query(name, "A", qid=1)
    return Packet([Ether(), IPv4(src=src, dst="8.8.8.8"), UDP(sport=40000, dport=53), query])


class ArpSpoofTests(unittest.TestCase):
    def test_mac_change_alert(self):
        detector = ArpSpoofDetector(gateway_ip="192.168.1.1")
        self.assertEqual(detector.feed(arp_packet("aa:bb:cc:dd:ee:01", "192.168.1.1"), 1.0), [])
        alerts = detector.feed(arp_packet("aa:bb:cc:dd:ee:02", "192.168.1.1"), 2.0)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.kind, "arp-spoof")
        self.assertEqual(alert.severity, "high")
        self.assertTrue(alert.evidence["gateway"])
        self.assertEqual(alert.evidence["old_mac"], "aa:bb:cc:dd:ee:01")

    def test_same_mac_no_alert(self):
        detector = ArpSpoofDetector()
        detector.feed(arp_packet("aa:bb:cc:dd:ee:01", "10.0.0.2"), 1.0)
        self.assertEqual(detector.feed(arp_packet("aa:bb:cc:dd:ee:01", "10.0.0.2"), 2.0), [])

    def test_ignores_zero_ip(self):
        detector = ArpSpoofDetector()
        self.assertEqual(detector.feed(arp_packet("aa:bb:cc:dd:ee:01", "0.0.0.0"), 1.0), [])

    def test_non_arp_ignored(self):
        detector = ArpSpoofDetector()
        self.assertEqual(detector.feed(tcp_packet(), 1.0), [])


class SynFloodTests(unittest.TestCase):
    def test_threshold_alert(self):
        detector = SynFloodDetector(window=10.0, threshold=5, cooldown=100.0)
        alerts = []
        for index in range(5):
            alerts.extend(detector.feed(tcp_packet(dst="10.0.0.9", dport=80), float(index)))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "syn-flood")
        self.assertEqual(alerts[0].evidence["syn_count"], 5)

    def test_cooldown(self):
        detector = SynFloodDetector(window=10.0, threshold=3, cooldown=100.0)
        for index in range(3):
            detector.feed(tcp_packet(), float(index))
        self.assertEqual(detector.feed(tcp_packet(), 3.0), [])

    def test_ack_not_counted(self):
        detector = SynFloodDetector(window=10.0, threshold=2, cooldown=100.0)
        for index in range(5):
            detector.feed(tcp_packet(flags="A"), float(index))
        self.assertEqual(detector.alerts, [])


class PortScanTests(unittest.TestCase):
    def test_distinct_ports(self):
        detector = PortScanDetector(window=10.0, port_threshold=5, cooldown=100.0)
        alerts = []
        for port in range(1, 6):
            alerts.extend(detector.feed(tcp_packet(dport=port), float(port)))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "port-scan")
        self.assertEqual(alerts[0].evidence["ports"], 5)

    def test_repeated_port_not_scan(self):
        detector = PortScanDetector(window=10.0, port_threshold=3, cooldown=100.0)
        for index in range(10):
            detector.feed(tcp_packet(dport=443), float(index))
        self.assertEqual(detector.alerts, [])

    def test_window_expiry(self):
        detector = PortScanDetector(window=5.0, port_threshold=3, cooldown=100.0)
        detector.feed(tcp_packet(dport=1), 0.0)
        detector.feed(tcp_packet(dport=2), 1.0)
        detector.feed(tcp_packet(dport=3), 100.0)
        self.assertEqual(detector.alerts, [])


class DnsTunnelTests(unittest.TestCase):
    def test_long_label(self):
        detector = DnsTunnelDetector(window=60.0, label_threshold=40, query_threshold=100, cooldown=0.0)
        alerts = detector.feed(dns_packet("a" * 50 + ".example.com"), 1.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "dns-tunnel")
        self.assertEqual(alerts[0].evidence["longest_label"], 50)

    def test_volume(self):
        detector = DnsTunnelDetector(window=60.0, label_threshold=100, query_threshold=5, cooldown=0.0)
        alerts = []
        for index in range(5):
            alerts.extend(detector.feed(dns_packet("abc%d.example.com" % index), float(index)))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence["unique_queries"], 5)

    def test_normal_queries_quiet(self):
        detector = DnsTunnelDetector(window=60.0, label_threshold=40, query_threshold=30)
        for index in range(3):
            detector.feed(dns_packet("www.example.com"), float(index))
        self.assertEqual(detector.alerts, [])

    def test_response_ignored(self):
        detector = DnsTunnelDetector(window=60.0, label_threshold=1, query_threshold=1)
        query = DNS.query("example.com", "A", qid=1)
        response = DNS.spoof_a(query, "1.2.3.4")
        packet = Packet([Ether(), IPv4(src="8.8.8.8", dst="10.0.0.5"), UDP(sport=53, dport=40000), response])
        self.assertEqual(detector.feed(packet, 1.0), [])


class RunDetectorsTests(unittest.TestCase):
    def test_aggregate_sorted(self):
        records = []
        for index in range(5):
            records.append((float(index), tcp_packet(dport=index + 1)))
        alerts = run_detectors(records, detectors=[PortScanDetector(window=10.0, port_threshold=3, cooldown=100.0)])
        self.assertEqual(len(alerts), 1)
        self.assertIsInstance(alerts[0].to_dict()["evidence"], dict)

    def test_default_detectors(self):
        alerts = run_detectors([(1.0, tcp_packet())], detectors=[SynFloodDetector(threshold=1, window=10.0)])
        self.assertEqual(alerts[0].kind, "syn-flood")


if __name__ == "__main__":
    unittest.main()


class AlertSerializationTests(unittest.TestCase):
    def test_to_dict(self):
        detector = ArpSpoofDetector()
        detector.feed(arp_packet("aa:bb:cc:dd:ee:01", "10.0.0.2"), 1.0)
        alert = detector.feed(arp_packet("aa:bb:cc:dd:ee:02", "10.0.0.2"), 2.0)[0]
        data = alert.to_dict()
        self.assertEqual(data["ts"], 2.0)
        self.assertEqual(data["evidence"]["new_mac"], "aa:bb:cc:dd:ee:02")

    def test_threshold_boundary(self):
        detector = SynFloodDetector(window=10.0, threshold=3, cooldown=100.0)
        self.assertEqual(detector.feed(tcp_packet(), 0.0), [])
        self.assertEqual(detector.feed(tcp_packet(), 1.0), [])
        self.assertEqual(len(detector.feed(tcp_packet(), 2.0)), 1)
