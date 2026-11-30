"""Canlı ağ işlemleri: port tarama, SYN tarama, paket yakalama, OS tahmini.

Bu modüldeki işlevler yalnızca **yetkili olduğunuz laboratuvar ağlarında**
kullanılmalıdır. Ham soket gerektiren işlevler root/administrator ister;
yetki yoksa ``PrivilegeError`` yükseltir.

macOS ve Linux'ta çalışan kısım ``tcp_connect_scan`` (root'suz) ve
``guess_os`` (offline). ``syn_scan`` / ``sniff`` / ``send_ip`` root ister.
"""

from __future__ import annotations

import json
import os
import random
import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from .layers import ICMP, IPv4, TCP, Packet
from .utils import PacketError

__all__ = [
    "PrivilegeError",
    "have_privileges",
    "require_privileges",
    "parse_port_spec",
    "tcp_connect_scan",
    "syn_scan",
    "sniff",
    "send_ip",
    "guess_os",
    "local_ip_for",
]

_OPEN = "open"
_CLOSED = "closed"
_FILTERED = "filtered"
_ERROR = "error"


class PrivilegeError(RuntimeError):
    """İşlem root/administrator yetkisi gerektiriyor."""


def have_privileges() -> bool:
    """POSIX'te euid 0 mı (Windows'ta her zaman True)."""
    if os.name == "nt":
        return True
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - egzotik platform
        return False


def require_privileges(action: str = "bu işlem") -> None:
    if not have_privileges():
        raise PrivilegeError(
            "%s ham soket gerektirir; sudo/administrator ile çalıştırın" % action
        )


def parse_port_spec(spec: str):
    """'22,80,443,8000-8010' biçimini port listesine çevirir."""
    if isinstance(spec, (list, tuple, set)):
        ports = set()
        for item in spec:
            ports.update(parse_port_spec(str(item)))
        return sorted(ports)
    if not isinstance(spec, str):
        raise PacketError("port listesi metin olmalı")
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            if not start_text.strip().isdigit() or not end_text.strip().isdigit():
                raise PacketError("geçersiz port aralığı: %r" % chunk)
            start, end = int(start_text), int(end_text)
            if start > end:
                start, end = end, start
            if start < 1 or end > 65535:
                raise PacketError("portlar 1..65535 aralığında olmalı")
            ports.update(range(start, end + 1))
        else:
            if not chunk.isdigit():
                raise PacketError("geçersiz port: %r" % chunk)
            port = int(chunk)
            if not 1 <= port <= 65535:
                raise PacketError("portlar 1..65535 aralığında olmalı")
            ports.add(port)
    if not ports:
        raise PacketError("port listesi boş")
    return sorted(ports)


def local_ip_for(destination: str) -> str:
    """Hedefe giden yerel arayüzün IP'sini bulur (paket göndermez)."""
    try:
        destination = socket.gethostbyname(destination)
    except socket.gaierror as exc:
        raise PacketError("hedef çözümlenemedi: %s" % exc) from None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((destination, 53))
        return probe.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        probe.close()


def tcp_connect_scan(host: str, ports, timeout: float = 0.5, workers: int = 32):
    """Tam TCP el sıkışmasıyla port taraması (root gerekmez)."""
    port_list = parse_port_spec(ports)
    try:
        address = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise PacketError("hedef çözümlenemedi: %s" % exc) from None
    results = []

    def probe(port: int) -> dict:
        started = time.perf_counter()
        state = _ERROR
        detail = ""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((address, port))
            if code == 0:
                state = _OPEN
            elif code in (61, 111):  # macOS / Linux connection refused
                state = _CLOSED
            elif code in (35, 110, 113):  # timeout / unreachable
                state = _FILTERED
            else:
                state = _FILTERED
                detail = "errno=%d" % code
        except socket.timeout:
            state = _FILTERED
        except OSError as exc:
            state = _FILTERED
            detail = str(exc)
        finally:
            sock.close()
        return {
            "port": port,
            "state": state,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "detail": detail,
        }

    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as executor:
        for result in executor.map(probe, port_list):
            results.append(result)
    results.sort(key=lambda item: item["port"])
    return results


def _build_syn(source_ip: str, destination_ip: str, source_port: int, destination_port: int, sequence: int):
    return (
        IPv4(src=source_ip, dst=destination_ip, ttl=64, identification=random.randint(0, 0xFFFF))
        / TCP(
            sport=source_port,
            dport=destination_port,
            seq=sequence,
            flags="S",
            window=64240,
            options=b"\x02\x04\x05\xb4",  # MSS 1460
        )
    )


def syn_scan(host: str, ports, timeout: float = 1.0, source_port: int = None):
    """Yarım açık (SYN) port taraması — root gerekir.

    Sonuçlar hedefe gönderilen SYN'lere gelen SYN-ACK (açık) veya
    RST (kapalı) yanıtlarına dayanır.
    """
    require_privileges("SYN taraması")
    port_list = parse_port_spec(ports)
    try:
        destination_ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise PacketError("hedef çözümlenemedi: %s" % exc) from None
    source_ip = local_ip_for(destination_ip)
    if source_port is None:
        source_port = random.randint(20000, 60000)

    send_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    send_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    receive_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    receive_socket.setblocking(False)
    running_source_port = source_port
    pending = {}
    try:
        for port in port_list:
            packet = _build_syn(
                source_ip, destination_ip, running_source_port, port, random.randint(0, 0xFFFFFFFF)
            )
            send_socket.sendto(bytes(packet), (destination_ip, 0))
            pending[(destination_ip, port, running_source_port)] = {
                "port": port,
                "state": _FILTERED,
                "elapsed_ms": None,
            }
            running_source_port += 1
            if running_source_port > 65000:
                running_source_port = source_port

        deadline = time.time() + float(timeout)
        results = []
        while pending and time.time() < deadline:
            ready, _, _ = select.select([receive_socket], [], [], max(0.0, deadline - time.time()))
            if not ready:
                continue
            try:
                data, _address = receive_socket.recvfrom(65535)
            except BlockingIOError:
                continue
            if len(data) < 20:
                continue
            try:
                parsed = Packet.parse(data, root=IPv4, deep=True)
            except PacketError:
                continue
            ip = parsed.get(IPv4)
            tcp = parsed.get(TCP)
            if ip is None or tcp is None:
                continue
            key = (ip.src, int(tcp.sport), int(tcp.dport))
            record = pending.pop(key, None)
            if record is None:
                continue
            if tcp.flags & 0x12 == 0x12:  # SYN+ACK
                record["state"] = _OPEN
            elif tcp.flags & 0x04:  # RST
                record["state"] = _CLOSED
            # Keşif amaçlı: yarım açık bağlantıyı kapat.
            if record["state"] == _OPEN:
                reset = IPv4(src=source_ip, dst=destination_ip) / TCP(
                    sport=int(tcp.dport),
                    dport=int(tcp.sport),
                    seq=int(tcp.ack),
                    ack=int(tcp.seq) + 1,
                    flags="R",
                )
                send_socket.sendto(bytes(reset), (destination_ip, 0))
            results.append(record)
        results.extend(pending.values())
        results.sort(key=lambda item: item["port"])
        return results
    finally:
        send_socket.close()
        receive_socket.close()


def sniff(count: int = 0, timeout: float = 5.0):
    """IP katmanı paket yakalar (root gerekir).

    Yalnızca IP gövdesi döner (Ethernet başlığı yok); ARP yakalanmaz.
    """
    require_privileges("Paket yakalama")
    if count and count < 0:
        raise ValueError("count negatif olamaz")
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sock.settimeout(0.2)
    deadline = time.time() + float(timeout) if timeout else None
    captured = 0
    try:
        while True:
            if count and captured >= count:
                return
            if deadline is not None and time.time() >= deadline:
                return
            try:
                data, _address = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            yield time.time(), data
            captured += 1
    finally:
        sock.close()


def send_ip(raw_packet: bytes, destination: str = None):
    """Ham IP paketi gönderir (root gerekir)."""
    require_privileges("Ham IP gönderimi")
    payload = bytes(raw_packet)
    if len(payload) < 20:
        raise PacketError("ham IP paketi en az 20 bayt olmalı")
    target = destination or socket.inet_ntoa(payload[16:20])
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    try:
        return sock.sendto(payload, (target, 0))
    finally:
        sock.close()


def guess_os(packet: Packet) -> dict:
    """Tahmini işletim sistemi (TTL/pencere/MSS sezgileri).

    Kesinlik iddiası yoktur; ``confidence`` her zaman düşüktür.
    """
    ip = packet.get(IPv4)
    tcp = packet.get(TCP)
    if ip is None:
        return {"os": "bilinmiyor", "confidence": "none", "reason": "IP katmanı yok"}
    ttl = int(ip.ttl)
    if ttl <= 64:
        family = "Unix/Linux/macOS"
    elif ttl <= 128:
        family = "Windows"
    else:
        family = "ağ cihazı"
    window = int(tcp.window) if tcp is not None else None
    mss = None
    if tcp is not None and tcp.options:
        options = bytes(tcp.options)
        index = 0
        while index + 4 <= len(options):
            kind = options[index]
            if kind == 0:
                break
            if kind == 1:
                index += 1
                continue
            length = options[index + 1]
            if length < 2 or index + length > len(options):
                break
            if kind == 2 and length == 4:
                mss = int.from_bytes(options[index + 2 : index + 4], "big")
            index += length
    hints = []
    if family == "Windows" and window in (65535, 8192, 64240):
        hints.append("pencere Windows'a uygun")
    if family.startswith("Unix") and window in (64240, 65535, 5840):
        hints.append("pencere Unix'e uygun")
    if mss == 1460:
        hints.append("MSS 1460")
    if tcp is not None and tcp.flags & 0x02 and not (tcp.flags & 0x10):
        hints.append("SYN paketi")
    return {
        "os": family,
        "confidence": "low",
        "ttl": ttl,
        "window": window,
        "mss": mss,
        "hints": hints,
    }


def to_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)
