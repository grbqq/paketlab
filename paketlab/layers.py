"""Katmanlı paket modeli: Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP.

Kullanım::

    pkt = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S")
    raw = bytes(pkt)
    parsed = Packet.parse(raw)
    parsed.get(TCP).flags_str  # "S"

Tasarım notları
---------------
* Her katman yalnızca kendi başlığını bilir; ``Packet`` alt katmandan üste
  doğru paketler ve her katmana bir üst katman referansı (``_underlayer``)
  verir. TCP/UDP checksum'ları bu referanstan sahte başlığı kurar.
* ``checksum`` / ``total_length`` / ``length`` alanları varsayılan ``None``
  ise otomatik hesaplanır; elle verilirse korunur.
* Ayrıştırmada katman sınırları alanlardan türetilir; kırpılmış veya
  tutarsız paketler ``ParseError`` ile reddedilir.
"""

from __future__ import annotations

import struct

from .checksum import (
    checksum16,
    pseudo_header_v4,
    pseudo_header_v6,
)
from .utils import (
    PacketError,
    bytes_to_ipv4,
    bytes_to_ipv6,
    bytes_to_mac,
    ipv4_to_bytes,
    ipv6_to_bytes,
    mac_to_bytes,
)

__all__ = [
    "PacketError",
    "ParseError",
    "Layer",
    "Raw",
    "Ether",
    "ARP",
    "IPv4",
    "IPv6",
    "TCP",
    "UDP",
    "ICMP",
    "Packet",
    "TCP_FLAGS",
    "flags_to_int",
    "flags_to_str",
]

TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80}
_FLAG_ORDER = "FSRPAUEC"

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD


class ParseError(PacketError):
    """Bayt dizisi geçerli bir pakete ayrıştırılamadı."""


def flags_to_int(flags) -> int:
    if isinstance(flags, int):
        if not 0 <= flags <= 0xFF:
            raise PacketError("TCP flags 0..255 olmalı")
        return flags
    if not isinstance(flags, str):
        raise PacketError("TCP flags metin veya int olmalı")
    value = 0
    for char in flags.upper():
        if char not in TCP_FLAGS:
            raise PacketError("bilinmeyen TCP flag: %r" % char)
        value |= TCP_FLAGS[char]
    return value


def flags_to_str(flags: int) -> str:
    return "".join(char for char in _FLAG_ORDER if flags & TCP_FLAGS[char])


class Layer:
    """Tüm katmanların ortak davranışı."""

    name = "layer"
    field_names = ()
    defaults = {}

    def __init__(self, **fields):
        for key, value in self.defaults.items():
            setattr(self, key, value)
        for key, value in fields.items():
            if key not in self.field_names:
                raise TypeError("%s bilinmeyen alan: %s" % (type(self).__name__, key))
            setattr(self, key, value)
        self.payload = b""
        self._underlayer = None
        self._next_layer = None

    # --- alt sınıflar uygular ---
    def header(self) -> bytes:
        raise NotImplementedError

    def finalize(self, payload: bytes) -> None:
        """Üst katman yükü bilindiğinde uzunluk/checksum hesapla."""

    def guess_next(self, payload: bytes):
        return None

    # --- ortak ---
    def pack(self, payload: bytes = b"") -> bytes:
        self.finalize(payload)
        return self.header() + payload

    def __bytes__(self) -> bytes:
        return self.pack(b"")

    def __truediv__(self, other):
        if isinstance(other, Packet):
            return Packet([self] + other.layers)
        if isinstance(other, Layer):
            return Packet([self, other])
        raise TypeError("katmana yalnızca Layer/Packet eklenebilir")

    def summary(self) -> str:
        return self.name

    def field_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.field_names}

    def __eq__(self, other) -> bool:
        return type(self) is type(other) and self.field_dict() == other.field_dict()

    def __ne__(self, other) -> bool:
        return not self == other

    def __repr__(self) -> str:
        return "<%s %s>" % (type(self).__name__, self.summary())

class Raw(Layer):
    """Ayrıştırılamayan üst katman yükü / ham baytlar."""

    name = "raw"
    field_names = ("data",)
    defaults = {"data": b""}

    def header(self) -> bytes:
        return b""

    def pack(self, payload: bytes = b"") -> bytes:
        return bytes(self.data) + payload

    def summary(self) -> str:
        return "raw (%d bayt)" % len(self.data)


class Ether(Layer):
    name = "ethernet"
    field_names = ("dst", "src", "type")
    defaults = {"dst": "ff:ff:ff:ff:ff:ff", "src": "00:00:00:00:00:00", "type": None}

    def finalize(self, payload: bytes) -> None:
        if self.type is None:
            nxt = self._next_layer
            if isinstance(nxt, IPv4):
                self.type = ETHERTYPE_IPV4
            elif isinstance(nxt, ARP):
                self.type = ETHERTYPE_ARP
            elif isinstance(nxt, IPv6):
                self.type = ETHERTYPE_IPV6
            else:
                self.type = ETHERTYPE_IPV4

    def header(self) -> bytes:
        return (
            mac_to_bytes(self.dst)
            + mac_to_bytes(self.src)
            + struct.pack("!H", int(self.type))
        )

    def guess_next(self, payload: bytes):
        if self.type == ETHERTYPE_IPV4:
            return IPv4
        if self.type == ETHERTYPE_ARP:
            return ARP
        if self.type == ETHERTYPE_IPV6:
            return IPv6
        return None

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 14:
            raise ParseError("Ethernet başlığı için en az 14 bayt gerekli")
        dst = bytes_to_mac(data[0:6])
        src = bytes_to_mac(data[6:12])
        ethertype = struct.unpack("!H", data[12:14])[0]
        return cls(dst=dst, src=src, type=ethertype), data[14:]

    def summary(self) -> str:
        ethertype = 0 if self.type is None else int(self.type)
        return "%s > %s type=0x%04x" % (self.src, self.dst, ethertype)


class ARP(Layer):
    name = "arp"
    field_names = (
        "hardware_type",
        "protocol_type",
        "hardware_len",
        "protocol_len",
        "op",
        "sender_mac",
        "sender_ip",
        "target_mac",
        "target_ip",
    )
    defaults = {
        "hardware_type": 1,
        "protocol_type": ETHERTYPE_IPV4,
        "hardware_len": 6,
        "protocol_len": 4,
        "op": 1,
        "sender_mac": "00:00:00:00:00:00",
        "sender_ip": "0.0.0.0",
        "target_mac": "00:00:00:00:00:00",
        "target_ip": "0.0.0.0",
    }

    def header(self) -> bytes:
        hlen = int(self.hardware_len)
        plen = int(self.protocol_len)
        sender_mac = mac_to_bytes(self.sender_mac) if hlen == 6 else bytes(self.sender_mac)
        target_mac = mac_to_bytes(self.target_mac) if hlen == 6 else bytes(self.target_mac)
        sender_ip = ipv4_to_bytes(self.sender_ip) if plen == 4 else bytes(self.sender_ip)
        target_ip = ipv4_to_bytes(self.target_ip) if plen == 4 else bytes(self.target_ip)
        if len(sender_mac) != hlen or len(target_mac) != hlen:
            raise PacketError("ARP donanım adresi uzunluğu uyuşmuyor")
        if len(sender_ip) != plen or len(target_ip) != plen:
            raise PacketError("ARP protokol adresi uzunluğu uyuşmuyor")
        return (
            struct.pack("!HHBBH", int(self.hardware_type), int(self.protocol_type), hlen, plen, int(self.op))
            + sender_mac
            + sender_ip
            + target_mac
            + target_ip
        )

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 8:
            raise ParseError("ARP başlığı için en az 8 bayt gerekli")
        hardware_type, protocol_type, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
        total = 8 + 2 * hlen + 2 * plen
        if len(data) < total:
            raise ParseError("ARP paketi kırpılmış")
        offset = 8
        sender_hw = data[offset : offset + hlen]
        offset += hlen
        sender_proto = data[offset : offset + plen]
        offset += plen
        target_hw = data[offset : offset + hlen]
        offset += hlen
        target_proto = data[offset : offset + plen]
        return (
            cls(
                hardware_type=hardware_type,
                protocol_type=protocol_type,
                hardware_len=hlen,
                protocol_len=plen,
                op=op,
                sender_mac=bytes_to_mac(sender_hw) if hlen == 6 else sender_hw,
                sender_ip=bytes_to_ipv4(sender_proto) if plen == 4 else sender_proto,
                target_mac=bytes_to_mac(target_hw) if hlen == 6 else target_hw,
                target_ip=bytes_to_ipv4(target_proto) if plen == 4 else target_proto,
            ),
            b"",
        )

    def summary(self) -> str:
        if int(self.op) == 1:
            return "who-has %s tell %s" % (self.target_ip, self.sender_ip)
        if int(self.op) == 2:
            return "%s is-at %s" % (self.sender_ip, self.sender_mac)
        return "ARP op=%d %s -> %s" % (int(self.op), self.sender_ip, self.target_ip)


class IPv4(Layer):
    name = "ipv4"
    field_names = (
        "version",
        "tos",
        "total_length",
        "identification",
        "flags",
        "frag_offset",
        "ttl",
        "protocol",
        "checksum",
        "src",
        "dst",
        "options",
    )
    defaults = {
        "version": 4,
        "tos": 0,
        "total_length": None,
        "identification": 0,
        "flags": 2,  # DF
        "frag_offset": 0,
        "ttl": 64,
        "protocol": None,
        "checksum": None,
        "src": "0.0.0.0",
        "dst": "0.0.0.0",
        "options": b"",
    }

    def finalize(self, payload: bytes) -> None:
        if self.protocol is None:
            self.protocol = _protocol_for_layer(self._next_layer)
        options = _padded_options(self.options)
        ihl = 5 + len(options) // 4
        if ihl > 15:
            raise PacketError("IPv4 seçenekleri çok uzun")
        self.total_length = ihl * 4 + len(payload)
        if self.checksum is None:
            self.checksum = checksum16(self._header_bytes(0, options, ihl, self.total_length))

    def _header_bytes(self, checksum_value: int, options: bytes, ihl: int, total_length: int) -> bytes:
        version_ihl = ((int(self.version) & 0x0F) << 4) | (ihl & 0x0F)
        flags_frag = ((int(self.flags) & 0x07) << 13) | (int(self.frag_offset) & 0x1FFF)
        return (
            struct.pack(
                "!BBHHHBBH",
                version_ihl,
                int(self.tos) & 0xFF,
                total_length,
                int(self.identification) & 0xFFFF,
                flags_frag,
                int(self.ttl) & 0xFF,
                int(self.protocol) & 0xFF,
                0 if checksum_value is None else checksum_value,
            )
            + ipv4_to_bytes(self.src)
            + ipv4_to_bytes(self.dst)
            + options
        )

    def header(self) -> bytes:
        options = _padded_options(self.options)
        ihl = 5 + len(options) // 4
        total = self.total_length if self.total_length is not None else ihl * 4
        checksum = 0 if self.checksum is None else int(self.checksum)
        return self._header_bytes(checksum, options, ihl, total)

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 20:
            raise ParseError("IPv4 başlığı için en az 20 bayt gerekli")
        version = data[0] >> 4
        if version != 4:
            raise ParseError("IPv4 sürüm alanı 4 değil: %d" % version)
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            raise ParseError("geçersiz IPv4 başlık uzunluğu")
        total_length, identification, flags_frag = struct.unpack("!HHH", data[2:8])
        if total_length < ihl:
            raise ParseError("IPv4 toplam uzunluğu başlıktan küçük")
        if total_length > len(data):
            raise ParseError("IPv4 paketi kırpılmış (%d > %d)" % (total_length, len(data)))
        layer = cls(
            version=4,
            tos=data[1],
            total_length=total_length,
            identification=identification,
            flags=(flags_frag >> 13) & 0x07,
            frag_offset=flags_frag & 0x1FFF,
            ttl=data[8],
            protocol=data[9],
            checksum=struct.unpack("!H", data[10:12])[0],
            src=bytes_to_ipv4(data[12:16]),
            dst=bytes_to_ipv4(data[16:20]),
            options=data[20:ihl],
        )
        return layer, data[ihl:total_length]

    def guess_next(self, payload: bytes):
        if self.protocol == 6:
            return TCP
        if self.protocol == 17:
            return UDP
        if self.protocol == 1:
            return ICMP
        return None

    def summary(self) -> str:
        protocol = "-" if self.protocol is None else int(self.protocol)
        return "%s > %s proto=%s ttl=%d" % (self.src, self.dst, protocol, int(self.ttl))


class IPv6(Layer):
    name = "ipv6"
    field_names = (
        "version",
        "traffic_class",
        "flow_label",
        "payload_length",
        "next_header",
        "hop_limit",
        "src",
        "dst",
    )
    defaults = {
        "version": 6,
        "traffic_class": 0,
        "flow_label": 0,
        "payload_length": None,
        "next_header": None,
        "hop_limit": 64,
        "src": "::",
        "dst": "::",
    }

    def finalize(self, payload: bytes) -> None:
        if self.next_header is None:
            self.next_header = _protocol_for_layer(self._next_layer)
        self.payload_length = len(payload)

    def header(self) -> bytes:
        first = (
            ((int(self.version) & 0x0F) << 28)
            | ((int(self.traffic_class) & 0xFF) << 20)
            | (int(self.flow_label) & 0xFFFFF)
        )
        length = self.payload_length if self.payload_length is not None else 0
        return (
            struct.pack("!IHBB", first, length, int(self.next_header) & 0xFF, int(self.hop_limit) & 0xFF)
            + ipv6_to_bytes(self.src)
            + ipv6_to_bytes(self.dst)
        )

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 40:
            raise ParseError("IPv6 başlığı için en az 40 bayt gerekli")
        first, payload_length, next_header, hop_limit = struct.unpack("!IHBB", data[:8])
        if (first >> 28) != 6:
            raise ParseError("IPv6 sürüm alanı 6 değil")
        if 40 + payload_length > len(data):
            raise ParseError("IPv6 paketi kırpılmış")
        layer = cls(
            version=6,
            traffic_class=(first >> 20) & 0xFF,
            flow_label=first & 0xFFFFF,
            payload_length=payload_length,
            next_header=next_header,
            hop_limit=hop_limit,
            src=bytes_to_ipv6(data[8:24]),
            dst=bytes_to_ipv6(data[24:40]),
        )
        return layer, data[40 : 40 + payload_length]

    def guess_next(self, payload: bytes):
        if self.next_header == 6:
            return TCP
        if self.next_header == 17:
            return UDP
        return None

    def summary(self) -> str:
        next_header = "-" if self.next_header is None else int(self.next_header)
        return "%s > %s next=%s hop=%d" % (self.src, self.dst, next_header, int(self.hop_limit))


class TCP(Layer):
    name = "tcp"
    field_names = (
        "sport",
        "dport",
        "seq",
        "ack",
        "reserved",
        "ns",
        "flags",
        "window",
        "checksum",
        "urgptr",
        "options",
    )
    defaults = {
        "sport": 0,
        "dport": 0,
        "seq": 0,
        "ack": 0,
        "reserved": 0,
        "ns": 0,
        "flags": 0,
        "window": 64240,
        "checksum": None,
        "urgptr": 0,
        "options": b"",
    }

    def __init__(self, **fields):
        super().__init__(**fields)
        if isinstance(self.flags, str):
            self.flags = flags_to_int(self.flags)

    @property
    def flags_str(self) -> str:
        return flags_to_str(int(self.flags))

    def finalize(self, payload: bytes) -> None:
        if self.checksum is None:
            options = _padded_options(self.options)
            data_offset = 5 + len(options) // 4
            if data_offset > 15:
                raise PacketError("TCP seçenekleri çok uzun")
            header = self._header_bytes(0, options, data_offset)
            under = self._underlayer
            if isinstance(under, IPv4):
                pseudo = pseudo_header_v4(
                    ipv4_to_bytes(under.src), ipv4_to_bytes(under.dst), 6, len(header) + len(payload)
                )
                self.checksum = checksum16(pseudo + header + payload)
            elif isinstance(under, IPv6):
                pseudo = pseudo_header_v6(
                    ipv6_to_bytes(under.src), ipv6_to_bytes(under.dst), 6, len(header) + len(payload)
                )
                self.checksum = checksum16(pseudo + header + payload)
            else:
                self.checksum = 0

    def _header_bytes(self, checksum_value: int, options: bytes, data_offset: int) -> bytes:
        offset_reserved_ns = ((data_offset & 0x0F) << 4) | ((int(self.reserved) & 0x07) << 1) | (int(self.ns) & 1)
        return (
            struct.pack("!HHII", int(self.sport), int(self.dport), int(self.seq), int(self.ack))
            + struct.pack("!B", offset_reserved_ns)
            + struct.pack("!B", int(self.flags) & 0xFF)
            + struct.pack("!HHH", int(self.window), 0 if checksum_value is None else int(checksum_value), int(self.urgptr))
            + options
        )

    def header(self) -> bytes:
        options = _padded_options(self.options)
        data_offset = 5 + len(options) // 4
        return self._header_bytes(0 if self.checksum is None else int(self.checksum), options, data_offset)

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 20:
            raise ParseError("TCP başlığı için en az 20 bayt gerekli")
        sport, dport, seq, ack = struct.unpack("!HHII", data[:12])
        offset_reserved_ns = data[12]
        data_offset = (offset_reserved_ns >> 4) & 0x0F
        if data_offset < 5:
            raise ParseError("geçersiz TCP veri ofseti")
        header_len = data_offset * 4
        if len(data) < header_len:
            raise ParseError("TCP başlığı kırpılmış")
        flags = data[13]
        window, checksum_value, urgptr = struct.unpack("!HHH", data[14:20])
        layer = cls(
            sport=sport,
            dport=dport,
            seq=seq,
            ack=ack,
            reserved=(offset_reserved_ns >> 1) & 0x07,
            ns=offset_reserved_ns & 1,
            flags=flags,
            window=window,
            checksum=checksum_value,
            urgptr=urgptr,
            options=data[20:header_len],
        )
        return layer, data[header_len:]

    def summary(self) -> str:
        return "%d > %d [%s] seq=%d ack=%d win=%d" % (
            int(self.sport),
            int(self.dport),
            self.flags_str or "-",
            int(self.seq),
            int(self.ack),
            int(self.window),
        )


class UDP(Layer):
    name = "udp"
    field_names = ("sport", "dport", "length", "checksum")
    defaults = {"sport": 0, "dport": 0, "length": None, "checksum": None}

    def finalize(self, payload: bytes) -> None:
        self.length = 8 + len(payload)
        if self.checksum is None:
            under = self._underlayer
            header = self.header()
            if isinstance(under, IPv4):
                pseudo = pseudo_header_v4(
                    ipv4_to_bytes(under.src), ipv4_to_bytes(under.dst), 17, self.length
                )
                computed = checksum16(pseudo + header + payload)
                self.checksum = computed if computed != 0 else 0xFFFF
            elif isinstance(under, IPv6):
                pseudo = pseudo_header_v6(
                    ipv6_to_bytes(under.src), ipv6_to_bytes(under.dst), 17, self.length
                )
                computed = checksum16(pseudo + header + payload)
                self.checksum = computed if computed != 0 else 0xFFFF
            else:
                self.checksum = 0

    def header(self) -> bytes:
        length = self.length if self.length is not None else 8
        return struct.pack(
            "!HHHH",
            int(self.sport),
            int(self.dport),
            length,
            0 if self.checksum is None else int(self.checksum),
        )

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 8:
            raise ParseError("UDP başlığı için en az 8 bayt gerekli")
        sport, dport, length, checksum_value = struct.unpack("!HHHH", data[:8])
        if length < 8:
            raise ParseError("geçersiz UDP uzunluğu")
        if length > len(data):
            raise ParseError("UDP paketi kırpılmış")
        layer = cls(sport=sport, dport=dport, length=length, checksum=checksum_value)
        return layer, data[8:length]

    def guess_next(self, payload: bytes):
        if len(payload) >= 12 and 53 in (int(self.sport), int(self.dport)):
            from .dns import DNS

            return DNS
        return None

    def summary(self) -> str:
        return "%d > %d len=%d" % (int(self.sport), int(self.dport), int(self.length or 8))


class ICMP(Layer):
    name = "icmp"
    field_names = ("type", "code", "checksum", "id", "seq")
    defaults = {"type": 8, "code": 0, "checksum": None, "id": 0, "seq": 0}

    def finalize(self, payload: bytes) -> None:
        if self.checksum is None:
            self.checksum = checksum16(self._header_bytes(0) + payload)

    def _header_bytes(self, checksum_value: int) -> bytes:
        return struct.pack(
            "!BBHHH",
            int(self.type) & 0xFF,
            int(self.code) & 0xFF,
            0 if checksum_value is None else int(checksum_value),
            int(self.id) & 0xFFFF,
            int(self.seq) & 0xFFFF,
        )

    def header(self) -> bytes:
        return self._header_bytes(0 if self.checksum is None else int(self.checksum))

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 8:
            raise ParseError("ICMP başlığı için en az 8 bayt gerekli")
        icmp_type, code, checksum_value, ident, sequence = struct.unpack("!BBHHH", data[:8])
        layer = cls(type=icmp_type, code=code, checksum=checksum_value, id=ident, seq=sequence)
        return layer, data[8:]

    def summary(self) -> str:
        names = {0: "echo-reply", 3: "unreachable", 8: "echo-request", 11: "time-exceeded"}
        return "%s id=%d seq=%d" % (names.get(int(self.type), "type=%d" % int(self.type)), int(self.id), int(self.seq))


def _padded_options(options) -> bytes:
    if not options:
        return b""
    options = bytes(options)
    remainder = len(options) % 4
    return options if remainder == 0 else options + b"\x00" * (4 - remainder)


def _protocol_for_layer(layer) -> int:
    if isinstance(layer, TCP):
        return 6
    if isinstance(layer, UDP):
        return 17
    if isinstance(layer, ICMP):
        return 1
    return 0


class Packet:
    """Katman listesi; alt katmandan üste doğru serileştirilir."""

    def __init__(self, layers=None):
        self.layers = list(layers or [])
        for layer in self.layers:
            if not isinstance(layer, Layer):
                raise TypeError("Packet yalnızca Layer nesneleri kabul eder")

    def __truediv__(self, other):
        if isinstance(other, Packet):
            return Packet(self.layers + other.layers)
        if isinstance(other, Layer):
            return Packet(self.layers + [other])
        raise TypeError("pakete yalnızca Layer/Packet eklenebilir")

    def __iter__(self):
        return iter(self.layers)

    def __len__(self):
        return len(self.layers)

    def __getitem__(self, index):
        return self.layers[index]

    def __bytes__(self) -> bytes:
        for index, layer in enumerate(self.layers):
            layer._underlayer = self.layers[index - 1] if index > 0 else None
            layer._next_layer = self.layers[index + 1] if index + 1 < len(self.layers) else None
        payload = b""
        for layer in reversed(self.layers):
            payload = layer.pack(payload)
        return payload

    def __eq__(self, other) -> bool:
        return isinstance(other, Packet) and self.layers == other.layers

    def __repr__(self) -> str:
        return "<Packet %s>" % self.summary()

    def get(self, layer_class):
        for layer in self.layers:
            if isinstance(layer, layer_class):
                return layer
        return None

    def haslayer(self, layer_class) -> bool:
        return self.get(layer_class) is not None

    def summary(self) -> str:
        return " / ".join(layer.summary() for layer in self.layers)

    def show(self) -> str:
        lines = []
        for index, layer in enumerate(self.layers):
            lines.append("[%d] %s" % (index, type(layer).__name__))
            for name in layer.field_names:
                value = getattr(layer, name)
                if isinstance(value, (bytes, bytearray)):
                    value = value.hex() if len(value) <= 64 else "%d bayt" % len(value)
                lines.append("    %-14s = %s" % (name, value))
        return "\n".join(lines)

    @classmethod
    def parse(cls, data: bytes, root=None, deep: bool = True):
        """Ham baytları katmanlara ayrıştırır.

        ``root`` verilmezse Ethernet varsayılır. ``deep=False`` yalnızca
        kök katmanı ayrıştırır (yük ``Raw`` olarak eklenir).
        """
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("parse verisi bytes olmalı")
        if root is None:
            root = Ether
        if not (isinstance(root, type) and issubclass(root, Layer)):
            raise TypeError("root bir Layer sınıfı olmalı")
        packet = cls()
        payload = bytes(data)
        current = root
        while current is not None:
            layer, payload = current.unpack_header(payload)
            packet.layers.append(layer)
            layer.payload = payload
            current = layer.guess_next(payload) if deep else None
        if payload:
            packet.layers.append(Raw(data=payload))
        return packet
