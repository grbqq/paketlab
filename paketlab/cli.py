"""PaketLab komut satırı arayüzü."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .detect import (
    ArpSpoofDetector,
    DnsTunnelDetector,
    PortScanDetector,
    SynFloodDetector,
    run_detectors,
)
from .flows import FlowTracker
from .layers import IPv4, IPv6, Packet, TCP, UDP, Ether, ICMP, ParseError
from .live import PrivilegeError
from .pcap import LINKTYPE_ETHERNET, LINKTYPE_RAW, PcapError, PcapReader, PcapWriter
from .utils import PacketError, hexdump

__all__ = ["main", "build_parser", "analyze_pcap"]


def _print(text: str = "") -> None:
    print(text)


def _json_print(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _root_for_linktype(linktype: int):
    if linktype == LINKTYPE_ETHERNET:
        return Ether
    if linktype == LINKTYPE_RAW:
        return IPv4
    raise PcapError("desteklenmeyen linktype: %d (yalnızca Ethernet=1 ve RAW=101)" % linktype)


def _parse_hex(text: str) -> bytes:
    cleaned = "".join(ch for ch in text if not ch.isspace())
    cleaned = cleaned.replace("0x", "").replace(":", "").replace("\\x", "")
    if len(cleaned) % 2:
        raise PacketError("hex metni çift sayıda karakter içermeli")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise PacketError("geçersiz hex: %s" % exc) from None


def _load_input(args):
    if args.hex:
        return _parse_hex(args.hex)
    if args.file:
        path = args.file
        if path == "-":
            data = sys.stdin.buffer.read()
            return data
        with open(path, "rb") as handle:
            return handle.read()
    data = sys.stdin.buffer.read()
    if not data:
        raise PacketError("girdi yok: --hex, --file veya stdin kullanın")
    return data


def analyze_pcap(path, root=None, limit=None, with_flows=False, with_alerts=False):
    with PcapReader(path) as reader:
        root_class = root or _root_for_linktype(reader.linktype)
        stats = {
            "path": path,
            "linktype": reader.linktype,
            "packets": 0,
            "bytes": 0,
            "protocols": {},
            "top_talkers": {},
            "flows": [],
            "alerts": [],
            "errors": 0,
        }
        tracker = FlowTracker() if with_flows else None
        records = []
        for timestamp, data in reader.packets():
            stats["packets"] += 1
            stats["bytes"] += len(data)
            try:
                packet = Packet.parse(data, root=root_class)
            except PacketError:
                stats["errors"] += 1
                continue
            for layer in packet:
                if isinstance(layer, IPv4):
                    stats["protocols"]["IPv4"] = stats["protocols"].get("IPv4", 0) + 1
                elif isinstance(layer, IPv6):
                    stats["protocols"]["IPv6"] = stats["protocols"].get("IPv6", 0) + 1
                elif isinstance(layer, TCP):
                    stats["protocols"]["TCP"] = stats["protocols"].get("TCP", 0) + 1
                elif isinstance(layer, UDP):
                    stats["protocols"]["UDP"] = stats["protocols"].get("UDP", 0) + 1
                elif isinstance(layer, ICMP):
                    stats["protocols"]["ICMP"] = stats["protocols"].get("ICMP", 0) + 1
            ip = packet.get(IPv4) or packet.get(IPv6)
            if ip is not None:
                stats["top_talkers"][ip.src] = stats["top_talkers"].get(ip.src, 0) + 1
            if tracker is not None:
                try:
                    tracker.feed(packet, timestamp)
                except ValueError:
                    pass
            if with_alerts:
                records.append((timestamp, packet))
            if limit and stats["packets"] >= limit:
                break
        if tracker is not None:
            stats["flows"] = [flow.to_dict() for flow in tracker.sorted_flows()]
        if with_alerts:
            stats["alerts"] = [
                alert.to_dict()
                for alert in run_detectors(
                    records,
                    detectors=[
                        ArpSpoofDetector(),
                        SynFloodDetector(),
                        PortScanDetector(),
                        DnsTunnelDetector(),
                    ],
                )
            ]
        stats["top_talkers"] = sorted(
            stats["top_talkers"].items(), key=lambda item: item[1], reverse=True
        )[:10]
        return stats


def cmd_decode(args) -> int:
    data = _load_input(args)
    root = IPv4 if args.root == "ip" else Ether
    packet = Packet.parse(data, root=root)
    if args.json:
        _json_print(
            {
                "length": len(data),
                "summary": packet.summary(),
                "layers": [
                    {
                        "name": type(layer).__name__,
                        "fields": {
                            key: (value.hex() if isinstance(value, (bytes, bytearray)) else value)
                            for key, value in layer.field_dict().items()
                        },
                    }
                    for layer in packet
                ],
            }
        )
        return 0
    _print("uzunluk: %d bayt" % len(data))
    _print("özet: %s" % packet.summary())
    _print()
    _print(packet.show())
    if args.hexdump:
        _print()
        _print(hexdump(data))
    return 0


def cmd_pcap(args) -> int:
    stats = analyze_pcap(
        args.file,
        limit=args.limit,
        with_flows=args.flows,
        with_alerts=args.alerts,
    )
    if args.json:
        _json_print(stats)
        return 0
    _print("dosya     : %s" % stats["path"])
    _print("linktype  : %d" % stats["linktype"])
    _print("paket     : %d (%d bayt, %d ayrıştırma hatası)" % (stats["packets"], stats["bytes"], stats["errors"]))
    if stats["protocols"]:
        _print("protokoller: " + ", ".join("%s=%d" % item for item in sorted(stats["protocols"].items())))
    if stats["top_talkers"]:
        _print("en çok konuşan kaynaklar:")
        for address, count in stats["top_talkers"]:
            _print("  %-15s %d paket" % (address, count))
    if stats["flows"]:
        _print("TCP akışları: %d" % len(stats["flows"]))
        for flow in stats["flows"]:
            _print(
                "  %s:%d -> %s:%d  istemci=%dB sunucu=%dB paket=%d"
                % (
                    flow["client"][0],
                    flow["client"][1],
                    flow["server"][0],
                    flow["server"][1],
                    flow["client_bytes"],
                    flow["server_bytes"],
                    flow["packets"],
                )
            )
    if stats["alerts"]:
        _print("uyarılar: %d" % len(stats["alerts"]))
        for alert in stats["alerts"]:
            _print("  [%s] %s" % (alert["severity"], alert["message"]))
    elif args.alerts:
        _print("uyarı yok")
    return 0


def cmd_detect(args) -> int:
    stats = analyze_pcap(args.file, limit=args.limit, with_alerts=True)
    if args.json:
        _json_print(stats["alerts"])
    elif not stats["alerts"]:
        _print("uyarı yok (%d paket tarandı)" % stats["packets"])
    else:
        _print("%d uyarı (%d paket):" % (len(stats["alerts"]), stats["packets"]))
        for alert in stats["alerts"]:
            _print(
                "  [%s] %-12s %s -> %s: %s"
                % (alert["severity"], alert["kind"], alert["src"], alert["dst"], alert["message"])
            )
    return 0


def cmd_scan(args) -> int:
    from .live import (
        PrivilegeError,
        parse_port_spec,
        syn_scan,
        tcp_connect_scan,
    )

    ports = parse_port_spec(args.ports)
    if args.syn:
        results = syn_scan(args.host, ports, timeout=args.timeout)
    else:
        results = tcp_connect_scan(args.host, ports, timeout=args.timeout, workers=args.workers)
    if args.json:
        _json_print({"host": args.host, "ports": results})
        return 0
    _print("%s üzerinde %d port tarandı:" % (args.host, len(results)))
    for record in results:
        _print("  %5d/tcp %-9s %s" % (record["port"], record["state"], record.get("detail", "")))
    return 0


def cmd_arp_scan(args) -> int:
    from .arp_scan import arp_scan

    results = arp_scan(
        subnet=args.subnet,
        iface=args.iface,
        wait=args.wait,
        limit=args.limit,
        include_self=args.include_self,
    )
    if args.json:
        _json_print({"subnet": results[0]["subnet"] if results else args.subnet, "hosts": results})
        return 0
    if not results:
        _print("canlı host bulunamadı (alt ağ: %s)" % (args.subnet or "otomatik"))
        return 0
    _print("%d canlı host:" % len(results))
    for record in results:
        _print("  %-15s %-17s %s" % (record["ip"], record["mac"], record.get("interface") or ""))
    return 0


def cmd_sniff(args) -> int:
    from .live import PrivilegeError, sniff

    if args.write:
        writer = PcapWriter(args.write, linktype=LINKTYPE_RAW)
    else:
        writer = None
    count = 0
    try:
        for timestamp, data in sniff(count=args.count, timeout=args.timeout):
            count += 1
            try:
                packet = Packet.parse(data, root=IPv4)
                summary = packet.summary()
            except PacketError:
                summary = "%d bayt (ayrıştırılamadı)" % len(data)
            _print("%.3f  %s" % (timestamp, summary))
            if writer is not None:
                writer.write(data, timestamp)
    finally:
        if writer is not None:
            writer.close()
    if writer is not None:
        _print("%d paket %s dosyasına yazıldı" % (count, args.write))
    return 0


def cmd_send(args) -> int:
    from .live import PrivilegeError, send_ip

    data = _load_input(args)
    sent = send_ip(data, args.destination)
    _print("%d bayt gönderildi" % sent)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="paketlab",
        description="PaketLab — sıfır bağımlılıklı ağ katmanı analiz ve red team laboratuvarı",
    )
    parser.add_argument("--version", action="version", version="paketlab %s" % __version__)
    subparsers = parser.add_subparsers(dest="command", metavar="komut")

    decode = subparsers.add_parser("decode", help="hex/dosya/stdin paketini ayrıştır")
    decode.add_argument("hex", nargs="?", help="hex bayt dizisi")
    decode.add_argument("--file", help="paket içeren dosya ('-' = stdin)")
    decode.add_argument("--root", choices=["ether", "ip"], default="ether", help="kök katman")
    decode.add_argument("--json", action="store_true", help="JSON çıktı")
    decode.add_argument("--hexdump", action="store_true", help="hexdump göster")
    decode.set_defaults(func=cmd_decode)

    pcap = subparsers.add_parser("pcap", help="pcap dosyasını özetle")
    pcap.add_argument("file", help="pcap dosyası")
    pcap.add_argument("--limit", type=int, help="en fazla paket sayısı")
    pcap.add_argument("--flows", action="store_true", help="TCP akışlarını birleştir")
    pcap.add_argument("--alerts", action="store_true", help="tespit kurallarını çalıştır")
    pcap.add_argument("--json", action="store_true", help="JSON çıktı")
    pcap.set_defaults(func=cmd_pcap)

    detect = subparsers.add_parser("detect", help="pcap üzerinde saldırı tespiti çalıştır")
    detect.add_argument("file", help="pcap dosyası")
    detect.add_argument("--limit", type=int, help="en fazla paket sayısı")
    detect.add_argument("--json", action="store_true", help="JSON çıktı")
    detect.set_defaults(func=cmd_detect)

    scan = subparsers.add_parser("scan", help="TCP port taraması")
    scan.add_argument("host", help="hedef ana bilgisayar")
    scan.add_argument("--ports", default="1-1024", help="port listesi (örn. 22,80,1000-1010)")
    scan.add_argument("--syn", action="store_true", help="SYN taraması (root gerekir)")
    scan.add_argument("--timeout", type=float, default=0.5, help="bağlantı zaman aşımı (sn)")
    scan.add_argument("--workers", type=int, default=32, help="eşzamanlı bağlantı sayısı")
    scan.add_argument("--json", action="store_true", help="JSON çıktı")
    scan.set_defaults(func=cmd_scan)

    arp_scan_parser = subparsers.add_parser(
        "arp-scan", help="yerel alt ağda ARP taraması (root gerekmez)"
    )
    arp_scan_parser.add_argument("--subnet", help="CIDR (varsayılan: arayüzün alt ağı)")
    arp_scan_parser.add_argument("--iface", help="arayüz (varsayılan: varsayılan rota)")
    arp_scan_parser.add_argument("--wait", type=float, default=1.5, help="yanıt bekleme süresi (sn)")
    arp_scan_parser.add_argument("--limit", type=int, default=4096, help="en fazla host sayısı")
    arp_scan_parser.add_argument("--include-self", action="store_true", help="kendi IP'yi de listele")
    arp_scan_parser.add_argument("--json", action="store_true", help="JSON çıktı")
    arp_scan_parser.set_defaults(func=cmd_arp_scan)

    sniff = subparsers.add_parser("sniff", help="canlı IP trafiği yakala (root gerekir)")
    sniff.add_argument("--count", type=int, default=0, help="0 = süresiz")
    sniff.add_argument("--timeout", type=float, default=5.0, help="yakalama süresi (sn)")
    sniff.add_argument("--write", help="yakalanan paketleri pcap olarak yaz")
    sniff.set_defaults(func=cmd_sniff)

    send = subparsers.add_parser("send", help="ham IP paketi gönder (root gerekir)")
    send.add_argument("hex", nargs="?", help="hex IP paketi")
    send.add_argument("--file", help="IP paketi içeren dosya")
    send.add_argument("--destination", help="hedef IP (varsayılan: başlıktan)")
    send.set_defaults(func=cmd_send)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except (PacketError, PcapError, ParseError) as exc:
        print("hata: %s" % exc, file=sys.stderr)
        return 1
    except PrivilegeError as exc:
        print("yetki hatası: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("dosya hatası: %s" % exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("iptal edildi", file=sys.stderr)
        return 130
