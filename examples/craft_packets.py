"""Katman üretme/ayrıştırma demosu — yetki gerektirmez."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from paketlab.dns import DNS
from paketlab.layers import ARP, Ether, IPv4, TCP, UDP, Packet


def main():
    # 1) ARP isteği: 192.168.1.10, ağ geçidini arıyor.
    arp = (
        Ether(dst="ff:ff:ff:ff:ff:ff", src="aa:bb:cc:dd:ee:ff")
        / ARP(
            op=1,
            sender_mac="aa:bb:cc:dd:ee:ff",
            sender_ip="192.168.1.10",
            target_ip="192.168.1.1",
        )
    )

    # 2) DNS sorgusu.
    dns = DNS.query("example.com", "A", qid=0x1234)
    query = Ether() / IPv4(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=40000, dport=53) / dns

    # 3) TCP SYN — sahte kaynakla paket üretimi (gönderilmez).
    syn = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S")

    for name, packet in (("ARP", arp), ("DNS", query), ("SYN", syn)):
        raw = bytes(packet)
        parsed = Packet.parse(raw)
        print("%-4s %3d bayt  %s" % (name, len(raw), parsed.summary()))
        print("     checksum'lar:", {type(layer).__name__: getattr(layer, "checksum", None) for layer in parsed})
        assert bytes(parsed) == raw, "yeniden üretim baytları eşleşmedi"
    print("\ntüm paketler üretilip ayrıştırıldı, yeniden üretim eşleşti.")


if __name__ == "__main__":
    main()
