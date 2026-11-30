"""Internet checksum (RFC 1071) ve TCP/UDP sahte başlıkları."""

from __future__ import annotations

__all__ = [
    "checksum16",
    "checksum_bytes",
    "pseudo_header_v4",
    "pseudo_header_v6",
]


def checksum16(data: bytes) -> int:
    """16-bit parçaların birer tümleyen toplamının birer tümleyeni."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("checksum verisi bytes olmalı")
    total = 0
    length = len(data)
    offset = 0
    while offset + 1 < length:
        total += (data[offset] << 8) | data[offset + 1]
        offset += 2
    if offset < length:  # tek bayt kaldıysa sonuna 0 eklenir
        total += data[offset] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def checksum_bytes(data: bytes) -> bytes:
    return checksum16(data).to_bytes(2, "big")


def pseudo_header_v4(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    if len(src) != 4 or len(dst) != 4:
        raise ValueError("IPv4 sahte başlığı 4 baytlık adres ister")
    return src + dst + b"\x00" + bytes([protocol]) + length.to_bytes(2, "big")


def pseudo_header_v6(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    if len(src) != 16 or len(dst) != 16:
        raise ValueError("IPv6 sahte başlığı 16 baytlık adres ister")
    return src + dst + length.to_bytes(4, "big") + b"\x00\x00\x00" + bytes([protocol])
