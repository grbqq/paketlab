"""Ağ saldırı tespit kuralları (offline pcap veya canlı akış).

Kurallar bilinçli olarak basit ve açıklanabilir eşik tabanlıdır; amaç
üretim IDS'i değil, red team laboratuvarında trafiği anlamlandırmak ve
saldırı üretimini karşı taraftan doğrulayabilmektir.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

from .dns import DNS
from .layers import ARP, IPv4, IPv6, TCP, UDP, Packet

__all__ = [
    "Alert",
    "Detector",
    "ArpSpoofDetector",
    "SynFloodDetector",
    "PortScanDetector",
    "DnsTunnelDetector",
    "run_detectors",
]


@dataclass
class Alert:
    ts: float
    kind: str
    severity: str
    src: str
    dst: str
    message: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ts": self.ts,
            "kind": self.kind,
            "severity": self.severity,
            "src": self.src,
            "dst": self.dst,
            "message": self.message,
            "evidence": self.evidence,
        }


class Detector:
    name = "detector"

    def __init__(self):
        self.alerts = []

    def feed(self, packet: Packet, timestamp: float = 0.0) -> list:
        raise NotImplementedError

    def _emit(self, alert: Alert) -> list:
        self.alerts.append(alert)
        return [alert]


def _network_address(packet: Packet) -> Optional[str]:
    ip = packet.get(IPv4) or packet.get(IPv6)
    return ip.src if ip is not None else None


class ArpSpoofDetector(Detector):
    """Aynı IP için MAC değişimini (ARP zehirlenmesi göstergesi) yakalar."""

    name = "arp-spoof"

    def __init__(self, gateway_ip: Optional[str] = None):
        super().__init__()
        self.mapping = {}
        self.gateway_ip = gateway_ip

    def feed(self, packet: Packet, timestamp: float = 0.0) -> list:
        arp = packet.get(ARP)
        if arp is None:
            return []
        if int(arp.op) not in (1, 2):
            return []
        sender_ip = arp.sender_ip
        sender_mac = arp.sender_mac
        if not isinstance(sender_ip, str) or sender_ip in ("0.0.0.0", "255.255.255.255"):
            return []
        previous = self.mapping.get(sender_ip)
        self.mapping[sender_ip] = sender_mac
        if previous is None or previous == sender_mac:
            return []
        gateway_note = " (ağ geçidi)" if sender_ip == self.gateway_ip else ""
        return self._emit(
            Alert(
                ts=timestamp,
                kind=self.name,
                severity="high",
                src=sender_mac,
                dst=sender_ip,
                message="%s için MAC değişti: %s -> %s%s" % (sender_ip, previous, sender_mac, gateway_note),
                evidence={"ip": sender_ip, "old_mac": previous, "new_mac": sender_mac, "gateway": sender_ip == self.gateway_ip},
            )
        )


class SynFloodDetector(Detector):
    """Kısa pencerede aynı hedefe aşırı SYN (el sıkışmasız) yakalar."""

    name = "syn-flood"

    def __init__(self, window: float = 10.0, threshold: int = 100, cooldown: float = 10.0):
        super().__init__()
        if window <= 0 or threshold <= 0:
            raise ValueError("window ve threshold pozitif olmalı")
        self.window = float(window)
        self.threshold = int(threshold)
        self.cooldown = float(cooldown)
        self._events = defaultdict(deque)
        self._last_alert = {}

    def feed(self, packet: Packet, timestamp: float = 0.0) -> list:
        tcp = packet.get(TCP)
        ip = packet.get(IPv4) or packet.get(IPv6)
        if tcp is None or ip is None:
            return []
        if not (tcp.flags & 0x02) or (tcp.flags & 0x10):
            return []
        key = (ip.dst, int(tcp.dport))
        events = self._events[key]
        events.append(timestamp)
        cutoff = timestamp - self.window
        while events and events[0] < cutoff:
            events.popleft()
        if len(events) < self.threshold:
            return []
        last = self._last_alert.get(key)
        if last is not None and timestamp - last < self.cooldown:
            return []
        self._last_alert[key] = timestamp
        return self._emit(
            Alert(
                ts=timestamp,
                kind=self.name,
                severity="medium",
                src=ip.src,
                dst=ip.dst,
                message="%s:%d hedefine %.1fs içinde %d SYN" % (ip.dst, int(tcp.dport), self.window, len(events)),
                evidence={"dst_port": int(tcp.dport), "syn_count": len(events), "window": self.window},
            )
        )


class PortScanDetector(Detector):
    """Tek kaynaktan kısa sürede çok sayıda farklı hedef portu yakalar."""

    name = "port-scan"

    def __init__(self, window: float = 10.0, port_threshold: int = 20, cooldown: float = 10.0):
        super().__init__()
        if window <= 0 or port_threshold <= 0:
            raise ValueError("window ve port_threshold pozitif olmalı")
        self.window = float(window)
        self.port_threshold = int(port_threshold)
        self.cooldown = float(cooldown)
        self._events = defaultdict(deque)
        self._last_alert = {}

    def feed(self, packet: Packet, timestamp: float = 0.0) -> list:
        tcp = packet.get(TCP)
        ip = packet.get(IPv4) or packet.get(IPv6)
        if tcp is None or ip is None:
            return []
        if not (tcp.flags & 0x02):
            return []
        events = self._events[ip.src]
        events.append((timestamp, int(tcp.dport), ip.dst))
        cutoff = timestamp - self.window
        while events and events[0][0] < cutoff:
            events.popleft()
        ports = {port for _ts, port, _dst in events}
        if len(ports) < self.port_threshold:
            return []
        last = self._last_alert.get(ip.src)
        if last is not None and timestamp - last < self.cooldown:
            return []
        self._last_alert[ip.src] = timestamp
        destinations = sorted({destination for _ts, _port, destination in events})
        return self._emit(
            Alert(
                ts=timestamp,
                kind=self.name,
                severity="medium",
                src=ip.src,
                dst=destinations[0] if len(destinations) == 1 else "%d hedef" % len(destinations),
                message="%s %.1fs içinde %d farklı porta SYN gönderdi" % (ip.src, self.window, len(ports)),
                evidence={"ports": len(ports), "destinations": destinations[:8], "window": self.window},
            )
        )


class DnsTunnelDetector(Detector):
    """Uzun etiketli/çok sayıda benzersiz alt alan adı sorgusunu yakalar."""

    name = "dns-tunnel"

    def __init__(self, window: float = 60.0, label_threshold: int = 40, query_threshold: int = 30, cooldown: float = 60.0):
        super().__init__()
        self.window = float(window)
        self.label_threshold = int(label_threshold)
        self.query_threshold = int(query_threshold)
        self.cooldown = float(cooldown)
        self._events = defaultdict(deque)
        self._last_alert = {}

    def feed(self, packet: Packet, timestamp: float = 0.0) -> list:
        dns = packet.get(DNS)
        ip = packet.get(IPv4) or packet.get(IPv6)
        if dns is None or ip is None or int(dns.qr) != 0:
            return []
        for question in dns.questions:
            name = question.get("name", "")
            labels = name.split(".")
            suffix = ".".join(labels[-2:]) if len(labels) >= 2 else name
            events = self._events[(ip.src, suffix)]
            events.append((timestamp, name))
            cutoff = timestamp - self.window
            while events and events[0][0] < cutoff:
                events.popleft()
            longest = max((len(label) for label in labels), default=0)
            unique = len({item for _ts, item in events})
            suspicious = longest >= self.label_threshold or unique >= self.query_threshold
            if not suspicious:
                continue
            last = self._last_alert.get((ip.src, suffix))
            if last is not None and timestamp - last < self.cooldown:
                continue
            self._last_alert[(ip.src, suffix)] = timestamp
            return self._emit(
                Alert(
                    ts=timestamp,
                    kind=self.name,
                    severity="medium",
                    src=ip.src,
                    dst=suffix,
                    message="%s -> %s: %d benzersiz sorgu, en uzun etiket %d" % (
                        ip.src,
                        suffix,
                        unique,
                        longest,
                    ),
                    evidence={"suffix": suffix, "unique_queries": unique, "longest_label": longest, "sample": name},
                )
            )
        return []


def run_detectors(records, detectors=None):
    """(zaman, Packet) çiftleri üzerinde tüm kuralları çalıştırır."""
    detectors = list(detectors or [
        ArpSpoofDetector(),
        SynFloodDetector(),
        PortScanDetector(),
        DnsTunnelDetector(),
    ])
    alerts = []
    for timestamp, packet in records:
        for detector in detectors:
            alerts.extend(detector.feed(packet, timestamp))
    alerts.sort(key=lambda alert: alert.ts)
    return alerts
