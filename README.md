# PaketLab

**Zero-dependency packet crafting, pcap analysis and network attack lab toolkit for Python.**

[![CI](https://github.com/grbqq/paketlab/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/paketlab/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Türkçe: [README.tr.md](README.tr.md)

PaketLab is a small, auditable alternative to heavy packet libraries: every layer,
checksum and parser is written with the Python standard library only. It is built
for labs, capture analysis and detection engineering — packet crafting, TCP stream
reassembly and four explainable detectors run **without root**; raw-socket features
(sniffing, SYN scan, raw IP send) need root.

## Features

| Area | What you get |
|---|---|
| Layers | Ethernet, ARP, IPv4, IPv6 (base header), TCP, UDP, ICMP, DNS, RAW payload |
| Crafting | `Ether() / IPv4(src=...) / TCP(dport=80, flags="S")` chaining, automatic lengths, IPv4 header checksum, TCP/UDP pseudo-header checksums, option padding |
| Parsing | Field-accurate dissection, tcpdump-like summaries, compressed DNS names, strict truncation checks |
| DNS | Query/response builder, `A/AAAA/CNAME/NS/PTR/MX/TXT/SOA` rdata, compression-pointer parsing, `spoof_a()` helper |
| Capture | Classic pcap read/write (µs and ns, both byte orders) |
| Flows | TCP stream reassembly with out-of-order buffering, retransmission removal, gap reporting, per-direction bytes |
| Detection | ARP spoof (MAC change), SYN flood, port scan, DNS tunneling — each with severity + evidence |
| Live (root) | IP sniffing, SYN scan, raw IP send |
| Live (no root) | TCP connect scan, ARP scan (UDP trigger + system ARP cache), passive OS guess |
| Discovery | ARP scan of the local subnet without raw sockets: IP↔MAC table as text or JSON |

## Install

No runtime dependencies, Python 3.9+. You do **not** need to install anything to
run from a checkout:

```bash
git clone https://github.com/grbqq/paketlab.git
cd paketlab
python3 -m paketlab --version
./bin/paketlab --version        # same thing, convenience launcher
```

Optional isolated install (recommended if you want the `paketlab` command):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .
.venv/bin/paketlab --version
```

> **macOS note:** the system Python often ships pip 21.x, which cannot do
> editable installs from `pyproject.toml`
> (`ERROR: File "setup.py" or "setup.cfg" not found`).
> Use the venv recipe above (upgrade pip *inside the venv*) or simply
> `python3 -m paketlab` — no install required.

In the examples below, `paketlab` can be replaced with `python3 -m paketlab`
or `./bin/paketlab` if you did not install the package.

## Quick start (library)

```python
from paketlab.layers import Ether, IPv4, TCP, UDP, Packet, Raw
from paketlab.dns import DNS

# Craft a DNS query
query = DNS.query("example.com", "A", qid=0x1234)
packet = (
    Ether()
    / IPv4(src="10.0.0.10", dst="8.8.8.8")
    / UDP(sport=40000, dport=53)
    / query
)
raw = bytes(packet)
print(len(raw), "bytes")
print(Packet.parse(raw).summary())
# 10.0.0.10 > 8.8.8.8 proto=17 ttl=64 / 40000 > 53 len=37 / query id=0x1234 example.com A
```

```python
from paketlab.pcap import read_pcap
from paketlab.flows import FlowTracker
from paketlab.layers import Packet, Ether

linktype, records = read_pcap("capture.pcap")
tracker = FlowTracker()
for timestamp, data in records:
    tracker.feed(Packet.parse(data, root=Ether), timestamp)
for flow in tracker.sorted_flows():
    print(flow.summary())
```

## Quick start (CLI)

```bash
# Decode a raw packet from hex
paketlab decode --hex "4500002800004000400600000a0000010a00000204d2005000000000000000005000020000" --root ip

# Summarize a capture and reassemble TCP streams
paketlab pcap capture.pcap --flows

# Run all detectors against a capture
paketlab detect capture.pcap

# Local network inventory (no root needed)
python3 -m paketlab arp-scan
python3 -m paketlab arp-scan --subnet 192.168.1.0/24 --json

# Authorized lab only:
paketlab scan 127.0.0.1 --ports 22,80,443
sudo paketlab scan 192.168.1.10 --ports 1-1024 --syn
sudo paketlab sniff --count 20 --write lab.pcap
```

## Detection rules

All detectors are deliberately simple and explainable — the goal is to understand
traffic in a lab, not to replace a production IDS.

| Rule | Trigger | Evidence |
|---|---|---|
| `arp-spoof` | One IP suddenly maps to a different MAC | old/new MAC, gateway flag |
| `syn-flood` | ≥ N SYNs to one target inside a window (no ACK) | SYN count, window, dst port |
| `port-scan` | ≥ N distinct destination ports from one source in a window | port count, destinations |
| `dns-tunnel` | Very long labels or many unique queries under one suffix | unique count, longest label, sample |

```python
from paketlab.detect import ArpSpoofDetector
from paketlab.layers import Packet, Ether

detector = ArpSpoofDetector(gateway_ip="192.168.1.1")
for timestamp, data in records:
    for alert in detector.feed(Packet.parse(data, root=Ether), timestamp):
        print(alert.severity, alert.message)
```

## Tests

```bash
python3 -m pytest tests/ -q
```

The suite covers RFC 1071 checksum vectors, every layer build/parse round-trip,
malformed/truncated input, DNS compression pointers, pcap endianness and timestamp
formats, stream reassembly (order, reordering, retransmission, gaps), all detectors,
CLI exit codes and root-gated code paths.

## Known limitations

- IPv6 extension headers are not parsed (base header + TCP/UDP only).
- pcapng is not supported; convert with `editcap -F pcap` or Wireshark.
- Live ARP spoofing is not included — ARP packet building and spoof *detection* are.
- `arp-scan` is cache-based: it probes the local subnet with UDP so the kernel fills
  the ARP cache, then reads it. It only sees hosts on the same L2 segment and skips
  hosts that do not answer ARP.
- Live capture on macOS uses raw IP sockets (no Ethernet/ARP frames).
- OS guessing is a heuristic with low confidence by design.

## Legal / authorized use

PaketLab is for **authorized security testing, education and your own lab networks**.
Scanning, sniffing or injecting traffic against systems you do not own or have written
permission to test is illegal in most jurisdictions. You are responsible for how you
use it.

## License

MIT — see [LICENSE](LICENSE).
