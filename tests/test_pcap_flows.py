"""pcap okuma/yazma ve TCP akış birleştirme testleri."""

import os
import struct
import tempfile
import unittest

from paketlab.flows import FlowTracker, TCPFlow
from paketlab.layers import IPv4, TCP, Packet, Ether, Raw
from paketlab.pcap import (
    LINKTYPE_ETHERNET,
    PcapError,
    PcapReader,
    PcapWriter,
    read_pcap,
    write_pcap,
)


def build_tcp(src, dst, sport, dport, seq, ack=0, flags="PA", payload=b""):
    packet = (
        Ether()
        / IPv4(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        packet = packet / Raw(data=payload)
    return packet


class PcapTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix="paketlab-pcap-")

    def path(self, name):
        return os.path.join(self.tempdir, name)

    def test_roundtrip_microseconds(self):
        records = [(1600000000.125, b"\x01\x02\x03"), (1600000001.5, b"hello")]
        target = self.path("a.pcap")
        write_pcap(target, records, linktype=LINKTYPE_ETHERNET)
        linktype, loaded = read_pcap(target)
        self.assertEqual(linktype, LINKTYPE_ETHERNET)
        self.assertEqual(loaded[0][1], b"\x01\x02\x03")
        self.assertAlmostEqual(loaded[0][0], 1600000000.125, places=5)
        self.assertAlmostEqual(loaded[1][0], 1600000001.5, places=5)

    def test_roundtrip_nanoseconds(self):
        target = self.path("n.pcap")
        with PcapWriter(target, nano=True) as writer:
            writer.write(b"x", 1.000000123)
        with PcapReader(target) as reader:
            self.assertTrue(reader.nano)
            timestamp, data = next(iter(reader.packets()))
        self.assertEqual(data, b"x")
        self.assertAlmostEqual(timestamp, 1.000000123, places=8)

    def test_big_endian_read(self):
        target = self.path("be.pcap")
        with open(target, "wb") as handle:
            handle.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            handle.write(struct.pack(">IIII", 10, 500000, 3, 3))
            handle.write(b"abc")
        with PcapReader(target) as reader:
            self.assertEqual(reader.endian, ">")
            timestamp, data = next(iter(reader.packets()))
        self.assertEqual(data, b"abc")
        self.assertAlmostEqual(timestamp, 10.5)

    def test_invalid_magic(self):
        target = self.path("bad.pcap")
        with open(target, "wb") as handle:
            handle.write(b"\x00" * 24)
        with self.assertRaises(PcapError):
            PcapReader(target)

    def test_truncated_packet(self):
        target = self.path("trunc.pcap")
        with open(target, "wb") as handle:
            handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            handle.write(struct.pack("<IIII", 10, 0, 100, 100))
            handle.write(b"short")
        reader = PcapReader(target)
        with self.assertRaises(PcapError):
            list(reader.packets())
        reader.close()

    def test_writer_rejects_oversized(self):
        target = self.path("big.pcap")
        with PcapWriter(target, snaplen=10) as writer:
            with self.assertRaises(PcapError):
                writer.write(b"x" * 11)


class FlowTests(unittest.TestCase):
    def test_in_order_stream(self):
        tracker = FlowTracker()
        packets = [
            build_tcp("10.0.0.1", "10.0.0.2", 40000, 80, 1000, flags="S"),
            build_tcp("10.0.0.2", "10.0.0.1", 80, 40000, 5000, ack=1001, flags="SA"),
            build_tcp("10.0.0.1", "10.0.0.2", 40000, 80, 1001, ack=5001, payload=b"GET / HTTP/1.1\r\n"),
            build_tcp("10.0.0.2", "10.0.0.1", 80, 40000, 5001, ack=1017, payload=b"HTTP/1.1 200 OK\r\n"),
        ]
        for index, packet in enumerate(packets):
            tracker.feed(Packet.parse(bytes(packet)), timestamp=float(index))
        self.assertEqual(len(tracker.flows), 1)
        flow = tracker.sorted_flows()[0]
        self.assertEqual(flow.client, ("10.0.0.1", 40000))
        self.assertEqual(flow.client_data, b"GET / HTTP/1.1\r\n")
        self.assertEqual(flow.server_data, b"HTTP/1.1 200 OK\r\n")
        self.assertTrue(flow.syn)
        self.assertEqual(flow.packets, 4)
        self.assertEqual(flow.to_dict()["client_bytes"], 16)

    def test_out_of_order(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 100, flags="S"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 106, payload=b"world"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 101, payload=b"hello"))))
        flow = tracker.sorted_flows()[0]
        self.assertEqual(flow.client_data, b"helloworld")

    def test_retransmission_ignored(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 100, flags="S"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 101, payload=b"hello"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 101, payload=b"hello"))))
        flow = tracker.sorted_flows()[0]
        self.assertEqual(flow.client_data, b"hello")
        self.assertEqual(flow.client_to_server.retransmissions, 1)

    def test_two_flows(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 100, flags="S"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.3", "10.0.0.4", 3, 4, 200, flags="S"))))
        self.assertEqual(len(tracker.flows), 2)
        self.assertEqual(len(tracker.summary()), 2)

    def test_non_tcp_rejected(self):
        from paketlab.layers import UDP

        packet = Packet([Ether(), IPv4(), UDP()])
        with self.assertRaises(ValueError):
            FlowTracker().feed(packet)

    def test_gap_reported(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 100, flags="S"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 110, payload=b"late"))))
        flow = tracker.sorted_flows()[0]
        self.assertEqual(flow.client_data, b"")
        self.assertGreaterEqual(flow.client_to_server.gaps, 1)


if __name__ == "__main__":
    unittest.main()


class PcapEdgeTests(unittest.TestCase):
    def test_empty_pcap(self):
        import tempfile

        path = os.path.join(tempfile.mkdtemp(prefix="paketlab-empty-"), "empty.pcap")
        write_pcap(path, [])
        linktype, records = read_pcap(path)
        self.assertEqual(records, [])
        self.assertEqual(linktype, 1)


class FlowFlagsTests(unittest.TestCase):
    def test_fin_and_rst(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 100, flags="S"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 101, flags="F"))))
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.1", "10.0.0.2", 1, 2, 102, flags="R"))))
        flow = tracker.sorted_flows()[0]
        self.assertTrue(flow.fin)
        self.assertTrue(flow.rst)

    def test_server_first_fallback(self):
        tracker = FlowTracker()
        tracker.feed(Packet.parse(bytes(build_tcp("10.0.0.2", "10.0.0.1", 80, 40000, 500, flags="SA"))))
        self.assertEqual(len(tracker.flows), 1)
        flow = tracker.sorted_flows()[0]
        self.assertIn("10.0.0.1", flow.key[0][0])
