# PaketLab mimarisi

## Modül haritası

```
paketlab/
├── utils.py       adres dönüşümleri (MAC/IPv4/IPv6), hexdump, PacketError
├── checksum.py    RFC 1071 internet checksum + IPv4/IPv6 sahte başlıkları
├── layers.py      Layer tabanı, Raw, Ether, ARP, IPv4, IPv6, TCP, UDP, ICMP, Packet
├── dns.py         DNS mesajları: üretim, ayrıştırma (sıkıştırma işaretçileri), spoof_a
├── pcap.py        klasik pcap oku/yaz (µs/ns, iki bayt sırası)
├── flows.py       TCP akış birleştirme
├── detect.py      ARP spoof / SYN flood / port scan / DNS tüneli kuralları
├── arp_scan.py    root'suz yerel ağ keşfi: UDP tetikleme + sistem ARP önbelleği
├── live.py        root'suz connect tarama, root'lu SYN tarama/sniff/gönderim, OS tahmini
└── cli.py         komut satırı (decode, pcap, detect, scan, sniff, send)
```

## Paket modeli

`Packet` sıralı bir `Layer` listesidir. Serileştirme **üstten alta doğru** yapılır:

```
TCP.pack(dns_bytes)  -> tcp_header + dns_bytes
IPv4.pack(tcp_bytes) -> ip_header(total_length, checksum) + tcp_bytes
Ether.pack(ip_bytes) -> ether_header(type) + ip_bytes
```

Her katman, üst katman yükünü görünce kendi uzunluk/checksum alanlarını
`finalize(payload)` içinde hesaplar. TCP/UDP checksum'ı için `Packet`, katmana
`_underlayer` (IPv4/IPv6) referansını verir; sahte başlık oradan kurulur.

Ayrıştırma tersidir: her sınıfın `unpack_header(data)` metodu `(layer, payload)`
döndürür; bir sonraki katman sınıfı `guess_next(payload)` ile seçilir
(EtherType → IPv4/ARP/IPv6, IP protokolü → TCP/UDP/ICMP, UDP port 53 → DNS).
Tanınmayan yük `Raw` olarak korunur, böylece `bytes(Packet.parse(x)) == x`
geçerli paketlerde sağlanır.

## Checksum

- IPv4 başlığı: başlık üzerinde RFC 1071.
- TCP/UDP: `sahte başlık + başlık (checksum=0) + yük`.
- ICMP: başlık + yük.
- Kullanıcı `checksum=` vermezse otomatik hesaplanır; elle verilirse korunur
  (bilinçli bozuk paket üretimi için).

## TCP akış birleştirme

Her yön için `next_seq` beklenen sıradır. Segmentler:

1. `seq == next_seq` → doğrudan eklenir, tampondaki bitişik parçalar boşaltılır.
2. `seq > next_seq` → sıra dışı tampona alınır (`pending`).
3. `seq < next_seq` → üst üste binen kısım kırpılır; tamamı eskiyse tekrar sayılır.

SYN, sıra numarası uzayında bir bayt tüketir; veri `seq+1`'den başlar. Boşluk
kalırsa `gaps`/`pending` sayaçları bunu raporlar. Uygulama katmanı ayrıştırması
yapılmaz; veri ham bayt olarak biriktirilir.

## Tespit kuralları

Kurallar `Detector.feed(packet, timestamp) -> [Alert]` arayüzünü uygular ve
pencere tabanlı sayaçlar tutar. Her uyarı `severity` ve `evidence` sözlüğü taşır;
böylece hem CLI'da insan okunur hem JSON'da makine işlenebilir çıktı verir.

- **ARP spoof**: IP → MAC eşlemesi değişirse; ağ geçidi IP'si verilmişse ek işaret.
- **SYN flood**: aynı `(hedef IP, hedef port)` için pencerede SYN sayısı eşiği.
- **Port scan**: tek kaynaktan pencerede farklı hedef port sayısı eşiği.
- **DNS tüneli**: etiket uzunluğu veya aynı alan adı altındaki benzersiz sorgu sayısı.

## ARP taraması (root'suz keşif)

`arp_scan`, alt ağdaki her adrese kısa bir UDP datagramı gönderir; çekirdek
hedefe ulaşmak için ARP çözümlemesi yapar ve gelen yanıtları önbelleğe yazar.
Ardından `arp -an` (yoksa `/proc/net/arp`) okunur, alt ağa ait IP↔MAC çiftleri
süzülür. Avantajı root gerektirmemesi; sınırı yalnızca aynı L2 segmentinde
çalışması ve ARP'ye yanıt vermeyen cihazları kaçırması.

Arayüz bilgisi `ifconfig`/`ip addr` çıktısından, varsayılan arayüz
`route -n get default`/`ip route` çıktısından ayrıştırılır; macOS ve Linux
biçimleri ayrı ayrı test edilir.

## Canlı işlemler ve yetki sınırı

| İşlev | Yetki | Not |
|---|---|---|
| `tcp_connect_scan` | yok | Tam TCP el sıkışması; `connect_ex` errno'ları ile durum |
| `guess_os` | yok | TTL + pencere + MSS sezgisi, düşük güven |
| `syn_scan` | root | Ham IP soketi + `IP_HDRINCL`; SYN-ACK/RST yanıtları |
| `sniff` | root | `AF_INET/SOCK_RAW/IPPROTO_IP`; IP gövdesi (Ethernet/ARP yok) |
| `send_ip` | root | Ham IP paketi gönderimi |

Yetki yoksa `PrivilegeError` yükseltilir; CLI bunu "yetki hatası" olarak raporlar.

## Test stratejisi

- RFC vektörleri: checksum (RFC 1071 örneği), DNS tel formatı.
- Tur testleri: her katman üret → ayrıştır → yeniden üret, alan karşılaştırması.
- Negatif testler: kırpılmış başlık, geçersiz sürüm/ofset, bozuk DNS işaretçisi.
- pcap: µs/ns, little/big-endian, kırpılmış paket, geçersiz sihirli sayı.
- Akış: sıralı, sıra dışı, tekrar, boşluk, iki ayrı akış.
- Tespit: eşik altı/üstü, bekleme süresi (cooldown), pencere taşması.
- CLI: çıkış kodları, JSON çıktısı, dosya hataları.
