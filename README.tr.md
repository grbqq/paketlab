# PaketLab

**Sıfır bağımlılıklı Python paket üretme, pcap analizi ve ağ saldırı laboratuvarı araç seti.**

[![CI](https://github.com/grbqq/paketlab/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/paketlab/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

English: [README.md](README.md)

PaketLab, ağır paket kütüphanelerine küçük ve denetlenebilir bir alternatiftir:
her katman, checksum ve ayrıştırıcı yalnızca Python standart kütüphanesiyle
yazılmıştır. Laboratuvar, pcap analizi ve tespit mühendisliği için tasarlandı —
paket üretme, TCP akış birleştirme ve dört açıklanabilir tespit kuralı **root
gerektirmez**; ham soket özellikleri (sniff, SYN tarama, ham IP gönderimi) root ister.

## Özellikler

| Alan | Ne var |
|---|---|
| Katmanlar | Ethernet, ARP, IPv4, IPv6 (temel başlık), TCP, UDP, ICMP, DNS, ham yük |
| Üretme | `Ether() / IPv4(src=...) / TCP(dport=80, flags="S")` zincirleme, otomatik uzunluklar, IPv4 checksum, TCP/UDP sahte başlık checksum'ları, seçenek dolgusu |
| Ayrıştırma | Alan alan çözümleme, tcpdump benzeri özet, sıkıştırılmış DNS adları, katı kırpılma denetimi |
| DNS | Sorgu/yanıt üretimi, `A/AAAA/CNAME/NS/PTR/MX/TXT/SOA`, sıkıştırma işaretçisi ayrıştırma, `spoof_a()` yardımcısı |
| Yakalama | Klasik pcap okuma/yazma (µs ve ns, iki bayt sırası) |
| Akışlar | TCP akış birleştirme: sıra dışı tamponlama, tekrar ayıklama, boşluk raporu, yön başına bayt |
| Tespit | ARP spoof (MAC değişimi), SYN flood, port taraması, DNS tüneli — her biri önem derecesi ve kanıtla |
| Canlı (root) | IP sniff, SYN tarama, ham IP gönderimi |
| Canlı (root'suz) | TCP connect taraması, ARP taraması (UDP tetikleme + sistem ARP önbelleği), pasif OS tahmini |
| Keşif | Ham soket olmadan yerel alt ağ ARP taraması: IP↔MAC tablosu (metin/JSON) |

## Kurulum

Çalışma zamanı bağımlılığı yok, Python 3.9+ yeterli. Depodan çalıştırmak için
**hiçbir şey kurmanız gerekmez**:

```bash
git clone https://github.com/grbqq/paketlab.git
cd paketlab
python3 -m paketlab --version
./bin/paketlab --version        # aynı şey, pratik başlatıcı
```

İsteğe bağlı izole kurulum (`paketlab` komutunu istiyorsanız):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .
.venv/bin/paketlab --version
```

> **macOS notu:** sistem Python'u genelde pip 21.x taşır; bu sürüm
> `pyproject.toml` tabanlı editable kurulumu desteklemez
> (`ERROR: File "setup.py" or "setup.cfg" not found`).
> Yukarıdaki venv tarifini kullanın (pip'i venv **içinde** güncelleyin) ya da
> doğrudan `python3 -m paketlab` çalıştırın — kurulum gerekmez.

Aşağıdaki örneklerde `paketlab` yerine kurulum yapmadıysanız
`python3 -m paketlab` veya `./bin/paketlab` yazabilirsiniz.

## Hızlı başlangıç (kütüphane)

```python
from paketlab.layers import Ether, IPv4, UDP, Packet
from paketlab.dns import DNS

query = DNS.query("example.com", "A", qid=0x1234)
packet = Ether() / IPv4(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=40000, dport=53) / query
raw = bytes(packet)
print(len(raw), "bayt")
print(Packet.parse(raw).summary())
# 10.0.0.10 > 8.8.8.8 proto=17 ttl=64 / 40000 > 53 len=37 / query id=0x1234 example.com A
```

```python
from paketlab.pcap import read_pcap
from paketlab.flows import FlowTracker
from paketlab.layers import Packet, Ether

linktype, records = read_pcap("yakalama.pcap")
tracker = FlowTracker()
for timestamp, data in records:
    tracker.feed(Packet.parse(data, root=Ether), timestamp)
for flow in tracker.sorted_flows():
    print(flow.summary())
```

## Hızlı başlangıç (CLI)

```bash
# Hex'ten ham paket çöz
paketlab decode --hex "4500002800004000400600000a0000010a00000204d2005000000000000000005000020000" --root ip

# pcap özetle ve TCP akışlarını birleştir
paketlab pcap yakalama.pcap --flows

# Tüm tespit kurallarını pcap üzerinde çalıştır
paketlab detect yakalama.pcap

# Yerel ağ envanteri (root gerekmez)
python3 -m paketlab arp-scan
python3 -m paketlab arp-scan --subnet 192.168.1.0/24 --json

# Yalnızca yetkili laboratuvar:
paketlab scan 127.0.0.1 --ports 22,80,443
sudo paketlab scan 192.168.1.10 --ports 1-1024 --syn
sudo paketlab sniff --count 20 --write lab.pcap
```

## Tespit kuralları

Kurallar bilinçli olarak basit ve açıklanabilirdir; amaç üretim IDS'i değil,
laboratuvarda trafiği anlamlandırmaktır.

| Kural | Tetikleyici | Kanıt |
|---|---|---|
| `arp-spoof` | Bir IP'nin MAC'i aniden değişir | eski/yeni MAC, ağ geçidi işareti |
| `syn-flood` | Pencere içinde aynı hedefe ≥ N SYN (ACK'siz) | SYN sayısı, pencere, hedef port |
| `port-scan` | Tek kaynaktan pencerede ≥ N farklı hedef port | port sayısı, hedefler |
| `dns-tunnel` | Çok uzun etiket veya tek alan adı altında çok benzersiz sorgu | benzersiz sayı, en uzun etiket, örnek |

```python
from paketlab.detect import ArpSpoofDetector
from paketlab.layers import Packet, Ether

detector = ArpSpoofDetector(gateway_ip="192.168.1.1")
for timestamp, data in records:
    for alert in detector.feed(Packet.parse(data, root=Ether), timestamp):
        print(alert.severity, alert.message)
```

## Testler

```bash
python3 -m pytest tests/ -q
```

Test seti RFC 1071 checksum vektörlerini, her katmanın üret/ayrıştır turunu,
bozuk/kırpılmış girdileri, DNS sıkıştırma işaretçilerini, pcap bayt sırası ve
zaman damgası biçimlerini, akış birleştirmeyi (sıra, sıra dışı, tekrar, boşluk),
tüm tespit kurallarını, CLI çıkış kodlarını ve root gerektiren yolların kapısını kapsar.

## Bilinen sınırlar

- IPv6 uzantı başlıkları ayrıştırılmaz (temel başlık + TCP/UDP).
- pcapng desteklenmez; `editcap -F pcap` veya Wireshark ile dönüştürün.
- Canlı ARP spoof yok — ARP paketi üretme ve spoof *tespiti* var.
- `arp-scan` önbellek tabanlıdır: yerel alt ağı UDP ile dürtüp çekirdeğin ARP
  önbelleğini doldurur, sonra okur. Yalnızca aynı L2 segmentindeki hostları görür;
  ARP'ye yanıt vermeyen cihazları atlar.
- macOS'ta canlı yakalama ham IP soketi kullanır (Ethernet/ARP çerçevesi yok).
- OS tahmini bilinçli olarak düşük güvenilirlikte bir sezgidir.

## Yasal / yetkili kullanım

PaketLab **yetkili güvenlik testleri, eğitim ve kendi laboratuvar ağlarınız** içindir.
Sahibi olmadığınız veya yazılı izin almadığınız sistemlere tarama, dinleme veya
trafik enjeksiyonu çoğu ülkede suçtur. Kullanım sorumluluğu size aittir.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
