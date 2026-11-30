"""PaketLab — sıfır bağımlılıklı ağ katmanı analiz ve red team laboratuvarı.

Hızlı başlangıç::

    from paketlab.layers import Ether, IPv4, TCP, Packet
    pkt = Ether() / IPv4(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="S")
    raw = bytes(pkt)
    print(Packet.parse(raw).summary())
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
