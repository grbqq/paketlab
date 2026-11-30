"""Klasik pcap (libpcap) okuma/yazma — harici bağımlılık yok.

Desteklenen: mikrosaniye (0xa1b2c3d4) ve nanosaniye (0xa1b23c4d) sihirli
sayıları, her iki bayt sırası. pcapng desteklenmez.
"""

from __future__ import annotations

import os
import struct

from .utils import PacketError

__all__ = [
    "PcapError",
    "LINKTYPE_ETHERNET",
    "LINKTYPE_RAW",
    "PcapReader",
    "PcapWriter",
    "read_pcap",
    "write_pcap",
]

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

_MAGIC_US = 0xA1B2C3D4
_MAGIC_NS = 0xA1B23C4D
_MAGIC_US_SWAPPED = 0xD4C3B2A1
_MAGIC_NS_SWAPPED = 0x4D3CB2A1
_MAX_PACKET = 64 * 1024 * 1024


class PcapError(PacketError):
    """pcap dosyası bozuk veya desteklenmiyor."""


class PcapWriter:
    """Ardışık paketleri klasik pcap dosyasına yazar."""

    def __init__(self, path, linktype: int = LINKTYPE_ETHERNET, snaplen: int = 262144, nano: bool = False):
        self.path = path
        self.linktype = int(linktype)
        self.snaplen = int(snaplen)
        self.nano = bool(nano)
        self._handle = open(path, "wb")
        magic = _MAGIC_NS if self.nano else _MAGIC_US
        self._handle.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, self.snaplen, self.linktype))

    def write(self, data: bytes, timestamp: float = 0.0) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise PcapError("paket verisi bytes olmalı")
        if len(data) > self.snaplen:
            raise PcapError("paket snaplen'i aşıyor")
        seconds = int(timestamp)
        fraction = timestamp - seconds
        if self.nano:
            sub = int(round(fraction * 1_000_000_000))
            if sub >= 1_000_000_000:
                seconds += 1
                sub -= 1_000_000_000
        else:
            sub = int(round(fraction * 1_000_000))
            if sub >= 1_000_000:
                seconds += 1
                sub -= 1_000_000
        self._handle.write(
            struct.pack("<IIII", seconds & 0xFFFFFFFF, sub, len(data), len(data))
        )
        self._handle.write(bytes(data))

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class PcapReader:
    """pcap dosyasını yineleyerek (zaman damgası, ham paket) döndürür."""

    def __init__(self, path):
        self.path = path
        self._handle = open(path, "rb")
        header = self._handle.read(24)
        if len(header) < 24:
            self._handle.close()
            raise PcapError("pcap başlığı eksik")
        (magic,) = struct.unpack("<I", header[:4])
        if magic in (_MAGIC_US, _MAGIC_NS):
            self.endian = "<"
        elif magic in (_MAGIC_US_SWAPPED, _MAGIC_NS_SWAPPED):
            self.endian = ">"
        else:
            self._handle.close()
            raise PcapError("geçersiz pcap sihirli sayısı: 0x%08x" % magic)
        major, minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
            self.endian + "HHiIII", header[4:24]
        )
        self.nano = magic in (_MAGIC_NS, _MAGIC_NS_SWAPPED)
        self.major = major
        self.minor = minor
        self.snaplen = snaplen
        self.linktype = linktype

    def packets(self):
        while True:
            header = self._handle.read(16)
            if not header:
                return
            if len(header) < 16:
                raise PcapError("paket başlığı kırpılmış")
            seconds, fraction, included, _original = struct.unpack(self.endian + "IIII", header)
            if included > _MAX_PACKET or included > max(self.snaplen, 1):
                raise PcapError("geçersiz paket uzunluğu: %d" % included)
            data = self._handle.read(included)
            if len(data) < included:
                raise PcapError("paket verisi kırpılmış")
            divisor = 1_000_000_000 if self.nano else 1_000_000
            yield seconds + fraction / divisor, data

    def __iter__(self):
        return self.packets()

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def read_pcap(path):
    """Tüm paketleri (zaman, veri) listesi olarak okur."""
    with PcapReader(path) as reader:
        packets = list(reader.packets())
        return reader.linktype, packets


def write_pcap(path, records, linktype: int = LINKTYPE_ETHERNET, nano: bool = False):
    """(zaman, veri) çiftlerini pcap dosyasına yazar."""
    with PcapWriter(path, linktype=linktype, nano=nano) as writer:
        for timestamp, data in records:
            writer.write(data, timestamp)


def exists(path) -> bool:
    return os.path.isfile(path)
