"""pcap analizi demosu.

Kullanım:
    python analyze_pcap.py yakalama.pcap
    python analyze_pcap.py            # sentetik demo pcap üretir
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import os
import sys
import tempfile

from paketlab.detect import run_detectors
from paketlab.flows import FlowTracker
from paketlab.layers import ARP, Ether, IPv4, TCP, Packet, Raw
from paketlab.pcap import PcapWriter, read_pcap


def build_demo(path):
    """ARP zehirlenmesi + port taraması içeren küçük bir pcap yazar."""
    records = []
    timestamp = 0.0

    def add(raw):
        nonlocal timestamp
        timestamp += 0.1
        records.append((timestamp, raw))

    # Ağ geçidi önce doğru MAC ile görünür, sonra MAC değişir (spoof).
    add(bytes(Ether() / ARP(op=2, sender_mac="aa:bb:cc:00:00:01", sender_ip="192.168.1.1", target_ip="192.168.1.10")))
    add(bytes(Ether() / ARP(op=2, sender_mac="aa:bb:cc:00:00:02", sender_ip="192.168.1.1", target_ip="192.168.1.10")))

    # Tek kaynaktan 25 farklı porta SYN (port taraması).
    for port in range(1, 26):
        add(bytes(Ether() / IPv4(src="192.168.1.66", dst="192.168.1.10") / TCP(sport=40000 + port, dport=port, flags="S")))

    # Basit TCP akışı.
    add(bytes(Ether() / IPv4(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=80, seq=100, flags="S")))
    add(bytes(Ether() / IPv4(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=80, seq=101, flags="PA") / Raw(data=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
    add(bytes(Ether() / IPv4(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=80, dport=50000, seq=900, ack=1027, flags="PA") / Raw(data=b"HTTP/1.1 200 OK\r\n")))

    with PcapWriter(path) as writer:
        for ts, raw in records:
            writer.write(raw, ts)
    return records


def analyze(records):
    root = Ether
    parsed = [Packet.parse(raw, root=root) for _ts, raw in records]

    tracker = FlowTracker()
    for (ts, _raw), packet in zip(records, parsed):
        try:
            tracker.feed(packet, ts)
        except ValueError:
            pass

    print("TCP akışları:")
    for flow in tracker.sorted_flows():
        print("  " + flow.summary())

    print("\ntespit uyarıları:")
    alerts = run_detectors([(ts, packet) for (ts, _raw), packet in zip(records, parsed)])
    if not alerts:
        print("  yok")
    for alert in alerts:
        print("  [%s] %-10s %s" % (alert.severity, alert.kind, alert.message))


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
        linktype, records = read_pcap(path)
        print("dosya: %s (linktype=%d, %d paket)\n" % (path, linktype, len(records)))
        analyze(records)
        return

    tempdir = tempfile.mkdtemp(prefix="paketlab-demo-")
    path = os.path.join(tempdir, "demo.pcap")
    records = build_demo(path)
    print("sentetik demo yazıldı: %s\n" % path)
    analyze(records)


if __name__ == "__main__":
    main()
