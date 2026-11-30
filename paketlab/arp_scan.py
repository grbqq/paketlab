"""Root gerektirmeyen yerel ağ keşfi: ARP önbelleği tabanlı tarama.

Yöntem: alt ağdaki her adrese kısa bir UDP datagramı gönderilir; çekirdek
hedefe ulaşmak için ARP çözümlemesi yapar, gelen ARP yanıtları önbelleğe
düşer. Ardından sistem ARP önbelleği (`arp -an`, yoksa `/proc/net/arp`)
okunup alt ağa ait IP↔MAC eşlemeleri çıkarılır.

Bu yöntem ham soket/root gerektirmez; yalnızca **yerel alt ağda** çalışır.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import time

from .utils import PacketError

__all__ = [
    "ArpScanError",
    "parse_arp_cache",
    "parse_interface_info",
    "interface_info",
    "default_interface",
    "subnet_hosts",
    "arp_scan",
]

_MAC_RE = re.compile(r"^[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2}){5}$")


def _normalize_mac(value):
    """MAC'i iki haneli küçük harfe çevirir; geçersiz/sıfırsa None."""
    if not isinstance(value, str) or not value:
        return None
    parts = value.split(":")
    if len(parts) != 6:
        return None
    octets = []
    for part in parts:
        if not 1 <= len(part) <= 2:
            return None
        try:
            octet = int(part, 16)
        except ValueError:
            return None
        octets.append(octet)
    normalized = ":".join("%02x" % octet for octet in octets)
    if normalized == "00:00:00:00:00:00":
        return None
    return normalized


class ArpScanError(PacketError):
    """ARP taraması yapılandırılamadı (arayüz/alt ağ/komut hatası)."""


def _run(command, timeout: float = 5.0) -> str:
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout or ""


def _valid_mac(value: str) -> bool:
    return _normalize_mac(value) is not None


def _is_multicast_mac(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x01)
    except (ValueError, IndexError):
        return True


def parse_arp_cache(text: str):
    """`arp -an` veya `/proc/net/arp` çıktısını kayıtlara çevirir.

    Dönen her kayıt: ``{"ip", "mac", "interface"}``. Tamamlanmamış
    (``incomplete``) veya geçersiz satırlar atlanır.
    """
    records = []
    if not text:
        return records
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # macOS/BSD: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
        match = re.search(
            r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>[0-9a-fA-F:]+)"
            r"(?:\s+on\s+(?P<iface>\S+))?",
            line,
        )
        if match:
            ip = match.group("ip")
            mac = _normalize_mac(match.group("mac"))
            if mac is None:
                continue
            records.append({"ip": ip, "mac": mac, "interface": match.group("iface")})
            continue
        # Linux + net-tools: 192.168.1.1 ether aa:bb:... C eth0
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "ether":
            mac = _normalize_mac(parts[2])
            if mac is None:
                continue
            records.append({"ip": parts[0], "mac": mac, "interface": parts[3] if len(parts) > 3 else None})
            continue
        # Linux /proc/net/arp: IP HWtype Flags HWaddress Mask Device
        if len(parts) >= 6 and parts[0].count(".") == 3:
            try:
                flags = int(parts[2], 16)
            except ValueError:
                continue
            mac = _normalize_mac(parts[3])
            if flags & 0x2 and mac is not None:
                records.append({"ip": parts[0], "mac": mac, "interface": parts[5]})
    return records


def read_arp_cache():
    """Sistem ARP önbelleğini okur (macOS/Linux)."""
    text = _run(["arp", "-an"])
    if not text and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            text = ""
    return parse_arp_cache(text)


def _parse_netmask(value: str):
    value = value.strip()
    if value.startswith("0x") or value.startswith("0X"):
        try:
            return ipaddress.IPv4Address(int(value, 16))
        except ValueError:
            return None
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def parse_interface_info(text: str):
    """`ifconfig` / `ip addr` çıktısından IP, netmask ve MAC çıkarır."""
    info = {"ip": None, "netmask": None, "mac": None, "cidr": None}
    if not text:
        return info
    # macOS/BSD: ether 46:28:4b:98:79:95 ; inet 192.168.1.7 netmask 0xffffff00
    match = re.search(r"^\s*ether\s+([0-9a-fA-F:]{17})", text, re.MULTILINE)
    if match:
        info["mac"] = match.group(1).lower()
    match = re.search(r"^\s*link/ether\s+([0-9a-fA-F:]{17})", text, re.MULTILINE)
    if match and not info["mac"]:
        info["mac"] = match.group(1).lower()

    match = re.search(r"^\s*inet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+netmask\s+(\S+)", text, re.MULTILINE)
    if match:
        info["ip"] = match.group(1)
        netmask = _parse_netmask(match.group(2))
        if netmask is not None:
            info["netmask"] = str(netmask)
    else:
        # Linux iproute2: inet 192.168.1.7/24 brd ...
        match = re.search(r"^\s*inet\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\b", text, re.MULTILINE)
        if match:
            info["ip"] = match.group(1)
            try:
                network = ipaddress.IPv4Network("0.0.0.0/%s" % match.group(2))
                info["netmask"] = str(network.netmask)
            except ValueError:
                info["netmask"] = None

    if info["ip"] and info["netmask"]:
        try:
            interface = ipaddress.IPv4Interface("%s/%s" % (info["ip"], info["netmask"]))
            info["cidr"] = str(interface.network)
        except ValueError:
            pass
    return info


def interface_info(iface: str, runner=None):
    """Belirtilen arayüzün IP/netmask/MAC bilgisini döndürür."""
    if not iface:
        raise ArpScanError("arayüz adı boş olamaz")
    runner = runner or _run
    text = runner(["ifconfig", iface])
    if not text:
        text = runner(["ip", "addr", "show", "dev", iface])
    info = parse_interface_info(text)
    info["interface"] = iface
    return info


def default_interface(runner=None) -> str:
    """Varsayılan rotanın arayüzünü bulur."""
    runner = runner or _run
    text = runner(["route", "-n", "get", "default"])
    match = re.search(r"^\s*interface:\s*(\S+)", text, re.MULTILINE)
    if match:
        return match.group(1)
    text = runner(["ip", "route", "show", "default"])
    match = re.search(r"\bdev\s+(\S+)", text)
    if match:
        return match.group(1)
    raise ArpScanError("varsayılan arayüz bulunamadı; --iface ile belirtin")


def subnet_hosts(cidr: str, limit: int = 4096):
    """CIDR içindeki kullanılabilir host adreslerini listeler (sınırlı)."""
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError as exc:
        raise ArpScanError("geçersiz alt ağ: %s" % exc) from None
    hosts = network.hosts()
    addresses = []
    for address in hosts:
        addresses.append(str(address))
        if len(addresses) > int(limit):
            raise ArpScanError(
                "alt ağ çok büyük (%s); --limit ile sınırlayın veya daha küçük bir CIDR verin"
                % network
            )
    return addresses


def _probe_hosts(hosts, port: int = 9):
    """ARP önbelleğini doldurmak için her adrese kısa UDP datagramı gönderir."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for host in hosts:
            try:
                sock.sendto(b"\x00", (host, port))
            except OSError:
                continue
    finally:
        sock.close()


def arp_scan(
    subnet: str = None,
    iface: str = None,
    wait: float = 1.5,
    port: int = 9,
    limit: int = 4096,
    include_self: bool = False,
    probe=None,
    cache_reader=None,
    interface_reader=None,
    sleeper=None,
):
    """Yerel alt ağda ARP taraması yapar ve IP↔MAC listesi döndürür."""
    if wait < 0:
        raise ArpScanError("wait negatif olamaz")
    probe = probe or _probe_hosts
    cache_reader = cache_reader or read_arp_cache
    interface_reader = interface_reader or interface_info
    sleeper = sleeper or time.sleep

    own_ip = None
    if not subnet:
        iface = iface or default_interface()
        info = interface_reader(iface)
        if not info.get("cidr"):
            raise ArpScanError(
                "%s arayüzü için IP/netmask okunamadı; --subnet ile alt ağ verin" % iface
            )
        subnet = info["cidr"]
        own_ip = info.get("ip")
    elif iface is not None or not include_self:
        try:
            info = interface_reader(iface or default_interface())
            own_ip = info.get("ip")
        except ArpScanError:
            own_ip = None

    network = ipaddress.IPv4Network(subnet, strict=False)
    hosts = subnet_hosts(str(network), limit=limit)
    probe(hosts, port=port)

    records = []
    deadline = time.time() + float(wait)
    previous_count = -1
    stable_rounds = 0
    while True:
        records = cache_reader()
        current = {
            record["ip"]: record
            for record in records
            if _valid_mac(record.get("mac", "")) and not _is_multicast_mac(record["mac"])
        }
        if len(current) == previous_count:
            stable_rounds += 1
        else:
            stable_rounds = 0
            previous_count = len(current)
        if time.time() >= deadline or stable_rounds >= 2:
            break
        sleeper(0.25)

    results = []
    for ip_text, record in current.items():
        try:
            address = ipaddress.IPv4Address(ip_text)
        except ValueError:
            continue
        if address not in network:
            continue
        if not include_self and own_ip and ip_text == own_ip:
            continue
        results.append(
            {
                "ip": ip_text,
                "mac": record["mac"],
                "interface": record.get("interface") or iface,
                "subnet": str(network),
            }
        )
    results.sort(key=lambda item: ipaddress.IPv4Address(item["ip"]))
    return results
