"""TCP akış birleştirme (stream reassembly).

Paket listesinden TCP oturumlarını yeniden kurar: sıra dışı segmentleri
tamponlar, tekrarları (retransmission) ayıklar, eksik segmentleri boşluk
olarak raporlar. Uygulama katmanı verisi ham bayt olarak biriktirilir.
"""

from __future__ import annotations

from .layers import IPv4, IPv6, TCP, Packet

__all__ = ["TCPFlow", "FlowTracker"]


class _Direction:
    """Tek yönlü bayt akışı."""

    def __init__(self):
        self.next_seq = None
        self.pending = {}
        self.data = bytearray()
        self.segments = 0
        self.retransmissions = 0
        self.out_of_order = 0
        self.gaps = 0

    def add(self, seq: int, payload: bytes) -> None:
        if not payload:
            return
        self.segments += 1
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            overlap = self.next_seq - seq
            if overlap >= len(payload):
                self.retransmissions += 1
                return
            payload = payload[overlap:]
            seq = self.next_seq
            self.retransmissions += 1
        if seq == self.next_seq:
            self.data.extend(payload)
            self.next_seq += len(payload)
            self._drain()
        elif seq > self.next_seq:
            self.pending[seq] = payload
            self.out_of_order += 1
            self.gaps = max(self.gaps, len(self.pending))
            # Çok uzun süre boşluk kalırsa biriktirmeyi sınırla.
            if len(self.pending) > 512:
                oldest = min(self.pending)
                self.gaps += 1
                self.pending.pop(oldest, None)

    def _drain(self) -> None:
        progressed = True
        while progressed and self.pending:
            progressed = False
            for start in sorted(self.pending):
                payload = self.pending[start]
                end = start + len(payload)
                if end <= self.next_seq:
                    del self.pending[start]
                elif start <= self.next_seq < end:
                    self.data.extend(payload[self.next_seq - start :])
                    self.next_seq = end
                    del self.pending[start]
                    progressed = True
                    break


class TCPFlow:
    """Bir TCP 4'lüsünün iki yönü."""

    def __init__(self, client, server):
        self.client = client  # (ip, port)
        self.server = server
        self.client_to_server = _Direction()
        self.server_to_client = _Direction()
        self.first_seen = None
        self.last_seen = None
        self.packets = 0
        self.syn = False
        self.fin = False
        self.rst = False

    @property
    def key(self):
        return (self.client, self.server)

    def add(self, packet, timestamp=None) -> None:
        tcp = packet.get(TCP)
        ip = packet.get(IPv4) or packet.get(IPv6)
        if tcp is None or ip is None:
            raise TypeError("TCPFlow.add bir IP/TCP paketi ister")
        if timestamp is not None:
            self.first_seen = timestamp if self.first_seen is None else self.first_seen
            self.last_seen = timestamp
        self.packets += 1
        if tcp.flags & 0x02:
            self.syn = True
        if tcp.flags & 0x01:
            self.fin = True
        if tcp.flags & 0x04:
            self.rst = True
        direction = self.client_to_server if (ip.src, int(tcp.sport)) == self.client else self.server_to_client
        sequence = int(tcp.seq)
        if tcp.flags & 0x02 and not (tcp.flags & 0x10):
            # SYN bir sıra numarası tüketir; veri akışı seq+1'den başlar.
            if direction.next_seq is None:
                direction.next_seq = sequence + 1
            sequence += 1
        direction.add(sequence, bytes(getattr(tcp, "payload", b"")))

    @property
    def client_data(self) -> bytes:
        return bytes(self.client_to_server.data)

    @property
    def server_data(self) -> bytes:
        return bytes(self.server_to_client.data)

    def summary(self) -> str:
        return "%s:%d -> %s:%d (%d paket, istemci %d B, sunucu %d B, boşluk %d/%d)" % (
            self.client[0],
            self.client[1],
            self.server[0],
            self.server[1],
            self.packets,
            len(self.client_data),
            len(self.server_data),
            self.client_to_server.gaps,
            self.server_to_client.gaps,
        )

    def to_dict(self) -> dict:
        return {
            "client": list(self.client),
            "server": list(self.server),
            "packets": self.packets,
            "client_bytes": len(self.client_data),
            "server_bytes": len(self.server_data),
            "syn": self.syn,
            "fin": self.fin,
            "rst": self.rst,
            "gaps": [self.client_to_server.gaps, self.server_to_client.gaps],
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class FlowTracker:
    """Paket akışından TCP oturumları çıkarır."""

    def __init__(self):
        self.flows = {}

    def feed(self, packet, timestamp=None) -> TCPFlow:
        if not isinstance(packet, Packet):
            raise TypeError("FlowTracker.feed bir Packet ister")
        tcp = packet.get(TCP)
        ip = packet.get(IPv4) or packet.get(IPv6)
        if tcp is None or ip is None:
            raise ValueError("yalnızca IP/TCP paketleri akışa girer")
        source = (ip.src, int(tcp.sport))
        destination = (ip.dst, int(tcp.dport))
        initiator = None
        if tcp.flags & 0x02 and not (tcp.flags & 0x10):
            initiator = (source, destination)
        elif (source, destination) in self.flows:
            initiator = (source, destination)
        elif (destination, source) in self.flows:
            initiator = (destination, source)
        else:
            initiator = tuple(sorted((source, destination)))
        key = initiator
        flow = self.flows.get(key)
        if flow is None:
            flow = TCPFlow(client=key[0], server=key[1])
            self.flows[key] = flow
        flow.add(packet, timestamp)
        return flow

    def sorted_flows(self):
        return sorted(self.flows.values(), key=lambda flow: (flow.first_seen or 0, flow.key))

    def summary(self) -> list:
        return [flow.summary() for flow in self.sorted_flows()]
