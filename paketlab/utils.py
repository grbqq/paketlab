"""Küçük yardımcılar: adres dönüşümleri ve hexdump."""

from __future__ import annotations

import ipaddress
import re

__all__ = [
    "PacketError",
    "mac_to_bytes",
    "bytes_to_mac",
    "ipv4_to_bytes",
    "bytes_to_ipv4",
    "ipv6_to_bytes",
    "bytes_to_ipv6",
    "ip_to_bytes",
    "hexdump",
]

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


class PacketError(ValueError):
    """Paket üretme/ayrıştırma hatası."""


def mac_to_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 6:
            raise PacketError("MAC adresi 6 bayt olmalı")
        return bytes(value)
    if not isinstance(value, str) or not _MAC_RE.match(value):
        raise PacketError("geçersiz MAC adresi: %r" % (value,))
    return bytes(int(part, 16) for part in value.split(":"))


def bytes_to_mac(value: bytes) -> str:
    if len(value) != 6:
        raise PacketError("MAC adresi 6 bayt olmalı")
    return ":".join("%02x" % byte for byte in value)


def ipv4_to_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 4:
            raise PacketError("IPv4 adresi 4 bayt olmalı")
        return bytes(value)
    try:
        return ipaddress.IPv4Address(value).packed
    except (ipaddress.AddressValueError, ValueError):
        raise PacketError("geçersiz IPv4 adresi: %r" % (value,)) from None


def bytes_to_ipv4(value: bytes) -> str:
    if len(value) != 4:
        raise PacketError("IPv4 adresi 4 bayt olmalı")
    return str(ipaddress.IPv4Address(bytes(value)))


def ipv6_to_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 16:
            raise PacketError("IPv6 adresi 16 bayt olmalı")
        return bytes(value)
    try:
        return ipaddress.IPv6Address(value).packed
    except (ipaddress.AddressValueError, ValueError):
        raise PacketError("geçersiz IPv6 adresi: %r" % (value,)) from None


def bytes_to_ipv6(value: bytes) -> str:
    if len(value) != 16:
        raise PacketError("IPv6 adresi 16 bayt olmalı")
    return str(ipaddress.IPv6Address(bytes(value)))


def ip_to_bytes(value) -> bytes:
    """IPv4 veya IPv6 adresini sürümüne göre bayta çevirir."""
    if isinstance(value, (bytes, bytearray)):
        if len(value) in (4, 16):
            return bytes(value)
        raise PacketError("IP adresi 4 veya 16 bayt olmalı")
    try:
        return ipaddress.ip_address(value).packed
    except ValueError:
        raise PacketError("geçersiz IP adresi: %r" % (value,)) from None


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join("%02x" % byte for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append("%04x  %-*s  %s" % (offset, width * 3 - 1, hex_part, ascii_part))
    return "\n".join(lines)
