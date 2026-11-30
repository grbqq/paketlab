"""DNS mesaj üretme/ayrıştırma (RFC 1035 + modern kayıt tipleri).

Sıkıştırma işaretçileri (*compression pointers*) ayrıştırmada desteklenir;
üretimde sıkıştırma yapılmaz (geçerli fakat daha büyük mesajlar üretir).

Kullanım::

    q = DNS.query("example.com", "A", qid=0x1234)
    pkt = Ether() / IPv4(src=...) / UDP(sport=40000, dport=53) / q
    parsed = Packet.parse(bytes(pkt))
    parsed.get(DNS).questions  # [{'name': 'example.com', 'qtype': 1, 'qclass': 1}]
"""

from __future__ import annotations

import os
import struct

from .layers import Layer, ParseError
from .utils import PacketError, bytes_to_ipv4, bytes_to_ipv6, ipv4_to_bytes, ipv6_to_bytes

__all__ = ["DNS", "DNS_TYPES", "DNS_TYPE_NAMES", "DNS_ERRORS", "type_to_int", "int_to_type"]

DNS_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "OPT": 41,
    "CAA": 257,
    "ANY": 255,
}
DNS_TYPE_NAMES = {value: key for key, value in DNS_TYPES.items()}
DNS_ERRORS = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

_MAX_NAME = 255
_MAX_POINTER_JUMPS = 32


def type_to_int(value) -> int:
    if isinstance(value, int):
        if not 0 <= value <= 0xFFFF:
            raise PacketError("DNS tipi 0..65535 olmalı")
        return value
    if isinstance(value, str):
        upper = value.upper()
        if upper in DNS_TYPES:
            return DNS_TYPES[upper]
        if upper.startswith("TYPE") and upper[4:].isdigit():
            return int(upper[4:])
    raise PacketError("bilinmeyen DNS tipi: %r" % (value,))


def int_to_type(value: int) -> str:
    return DNS_TYPE_NAMES.get(value, "TYPE%d" % value)


def _encode_name(name: str) -> bytes:
    if not isinstance(name, str):
        raise PacketError("DNS adı metin olmalı")
    name = name.rstrip(".")
    if name == "":
        return b"\x00"
    try:
        encoded = name.encode("idna")
    except UnicodeError:
        encoded = name.encode("ascii", "replace")
    if len(encoded) > _MAX_NAME - 1:
        raise PacketError("DNS adı çok uzun")
    parts = encoded.split(b".")
    output = bytearray()
    for part in parts:
        if not part or len(part) > 63:
            raise PacketError("geçersiz DNS etiketi: %r" % part)
        output.append(len(part))
        output.extend(part)
    output.append(0)
    return bytes(output)


def _read_name(data: bytes, offset: int):
    """Sıkıştırma işaretçilerini takip ederek adı okur."""
    labels = []
    jumped = False
    next_offset = None
    jumps = 0
    seen = set()
    while True:
        if offset >= len(data):
            raise ParseError("DNS adı veri dışına taşıyor")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ParseError("DNS sıkıştırma işaretçisi kırpılmış")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            jumps += 1
            if jumps > _MAX_POINTER_JUMPS or pointer in seen or pointer >= len(data):
                raise ParseError("DNS sıkıştırma işaretçisi döngüsü")
            seen.add(pointer)
            offset = pointer
            continue
        if length & 0xC0:
            raise ParseError("geçersiz DNS etiket uzunluğu")
        offset += 1
        if length == 0:
            break
        if offset + length > len(data):
            raise ParseError("DNS etiketi kırpılmış")
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), next_offset if jumped else offset


def _decode_rdata(rtype: int, data: bytes) -> object:
    if rtype == 1 and len(data) == 4:
        return bytes_to_ipv4(data)
    if rtype == 28 and len(data) == 16:
        return bytes_to_ipv6(data)
    if rtype in (2, 5, 12):
        name, _ = _read_name(data, 0)
        return name
    if rtype == 15 and len(data) >= 3:
        preference = struct.unpack("!H", data[:2])[0]
        exchange, _ = _read_name(data, 2)
        return {"preference": preference, "exchange": exchange}
    if rtype == 16:
        strings = []
        offset = 0
        while offset < len(data):
            length = data[offset]
            offset += 1
            if offset + length > len(data):
                raise ParseError("TXT kaydı kırpılmış")
            strings.append(data[offset : offset + length])
            offset += length
        return strings
    if rtype == 6:
        mname, offset = _read_name(data, 0)
        rname, offset = _read_name(data, offset)
        if offset + 20 > len(data):
            raise ParseError("SOA kaydı kırpılmış")
        values = struct.unpack("!IIIII", data[offset : offset + 20])
        return {
            "mname": mname,
            "rname": rname,
            "serial": values[0],
            "refresh": values[1],
            "retry": values[2],
            "expire": values[3],
            "minimum": values[4],
        }
    return data


def _encode_rdata(rtype: int, rdata) -> bytes:
    if rtype == 1:
        return ipv4_to_bytes(rdata)
    if rtype == 28:
        return ipv6_to_bytes(rdata)
    if rtype in (2, 5, 12):
        return _encode_name(rdata)
    if rtype == 15:
        if isinstance(rdata, dict):
            return struct.pack("!H", int(rdata["preference"])) + _encode_name(rdata["exchange"])
        raise PacketError("MX rdata sözlük olmalı")
    if rtype == 16:
        if isinstance(rdata, (bytes, bytearray)):
            rdata = [bytes(rdata)]
        output = bytearray()
        for item in rdata:
            chunk = bytes(item)
            if len(chunk) > 255:
                raise PacketError("TXT parçası 255 baytı aşamaz")
            output.append(len(chunk))
            output.extend(chunk)
        return bytes(output)
    if rtype == 6 and isinstance(rdata, dict):
        return (
            _encode_name(rdata["mname"])
            + _encode_name(rdata["rname"])
            + struct.pack(
                "!IIIII",
                int(rdata.get("serial", 0)),
                int(rdata.get("refresh", 0)),
                int(rdata.get("retry", 0)),
                int(rdata.get("expire", 0)),
                int(rdata.get("minimum", 0)),
            )
        )
    if isinstance(rdata, (bytes, bytearray)):
        return bytes(rdata)
    raise PacketError("bu rdata tipi kodlanamıyor: %s" % int_to_type(rtype))


class DNS(Layer):
    name = "dns"
    field_names = (
        "id",
        "qr",
        "opcode",
        "aa",
        "tc",
        "rd",
        "ra",
        "z",
        "rcode",
        "questions",
        "answers",
        "authorities",
        "additionals",
    )
    defaults = {
        "id": 0,
        "qr": 0,
        "opcode": 0,
        "aa": 0,
        "tc": 0,
        "rd": 1,
        "ra": 0,
        "z": 0,
        "rcode": 0,
        "questions": (),
        "answers": (),
        "authorities": (),
        "additionals": (),
    }

    @classmethod
    def query(cls, name: str, qtype="A", qid=None, rd: int = 1):
        identifier = struct.unpack("!H", os.urandom(2))[0] if qid is None else int(qid) & 0xFFFF
        return cls(
            id=identifier,
            qr=0,
            rd=rd,
            questions=[{"name": name, "qtype": type_to_int(qtype), "qclass": 1}],
        )

    @classmethod
    def response(cls, query, answers=None, authorities=None, additionals=None, rcode: int = 0):
        if not isinstance(query, DNS):
            raise PacketError("response bir DNS sorgusu ister")
        return cls(
            id=query.id,
            qr=1,
            opcode=query.opcode,
            rd=query.rd,
            ra=1,
            rcode=rcode,
            questions=list(query.questions),
            answers=list(answers or []),
            authorities=list(authorities or []),
            additionals=list(additionals or []),
        )

    @classmethod
    def spoof_a(cls, query, address: str, ttl: int = 60):
        if not isinstance(query, DNS) or not query.questions:
            raise PacketError("spoof_a bir soru içeren DNS sorgusu ister")
        question = query.questions[0]
        return cls.response(
            query,
            answers=[
                {
                    "name": question["name"],
                    "type": 1,
                    "class": 1,
                    "ttl": int(ttl),
                    "rdata": address,
                }
            ],
        )

    def _flags(self) -> int:
        return (
            ((int(self.qr) & 1) << 15)
            | ((int(self.opcode) & 0x0F) << 11)
            | ((int(self.aa) & 1) << 10)
            | ((int(self.tc) & 1) << 9)
            | ((int(self.rd) & 1) << 8)
            | ((int(self.ra) & 1) << 7)
            | ((int(self.z) & 0x07) << 4)
            | (int(self.rcode) & 0x0F)
        )

    def header(self) -> bytes:
        output = bytearray(
            struct.pack(
                "!HHHHHH",
                int(self.id) & 0xFFFF,
                self._flags(),
                len(self.questions),
                len(self.answers),
                len(self.authorities),
                len(self.additionals),
            )
        )
        for question in self.questions:
            output.extend(_encode_name(question["name"]))
            output.extend(
                struct.pack(
                    "!HH",
                    type_to_int(question.get("qtype", 1)),
                    int(question.get("qclass", 1)) & 0xFFFF,
                )
            )
        for section in (self.answers, self.authorities, self.additionals):
            for record in section:
                rtype = type_to_int(record.get("type", 1))
                rdata = _encode_rdata(rtype, record.get("rdata"))
                output.extend(_encode_name(record["name"]))
                output.extend(
                    struct.pack(
                        "!HHIH",
                        rtype,
                        int(record.get("class", 1)) & 0xFFFF,
                        int(record.get("ttl", 0)) & 0xFFFFFFFF,
                        len(rdata),
                    )
                )
                output.extend(rdata)
        return bytes(output)

    def pack(self, payload: bytes = b"") -> bytes:
        return self.header() + payload

    @classmethod
    def unpack_header(cls, data: bytes):
        if len(data) < 12:
            raise ParseError("DNS başlığı için en az 12 bayt gerekli")
        identifier, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
        offset = 12
        questions = []
        for _ in range(qdcount):
            name, offset = _read_name(data, offset)
            if offset + 4 > len(data):
                raise ParseError("DNS sorusu kırpılmış")
            qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
            offset += 4
            questions.append({"name": name, "qtype": qtype, "qclass": qclass})

        def read_records(count: int):
            nonlocal offset
            records = []
            for _ in range(count):
                name, offset = _read_name(data, offset)
                if offset + 10 > len(data):
                    raise ParseError("DNS kaydı kırpılmış")
                rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
                offset += 10
                if offset + rdlength > len(data):
                    raise ParseError("DNS rdata kırpılmış")
                rdata_bytes = data[offset : offset + rdlength]
                offset += rdlength
                records.append(
                    {
                        "name": name,
                        "type": rtype,
                        "class": rclass,
                        "ttl": ttl,
                        "rdata": _decode_rdata(rtype, rdata_bytes),
                    }
                )
            return records

        answers = read_records(ancount)
        authorities = read_records(nscount)
        additionals = read_records(arcount)

        layer = cls(
            id=identifier,
            qr=(flags >> 15) & 1,
            opcode=(flags >> 11) & 0x0F,
            aa=(flags >> 10) & 1,
            tc=(flags >> 9) & 1,
            rd=(flags >> 8) & 1,
            ra=(flags >> 7) & 1,
            z=(flags >> 4) & 0x07,
            rcode=flags & 0x0F,
            questions=questions,
            answers=answers,
            authorities=authorities,
            additionals=additionals,
        )
        return layer, data[offset:]

    def summary(self) -> str:
        if self.questions:
            question = self.questions[0]
            qtype = int_to_type(question["qtype"])
            if int(self.qr):
                return "response id=0x%04x %s %s answers=%d %s" % (
                    int(self.id),
                    question["name"],
                    qtype,
                    len(self.answers),
                    DNS_ERRORS.get(int(self.rcode), "rcode=%d" % int(self.rcode)),
                )
            return "query id=0x%04x %s %s" % (int(self.id), question["name"], qtype)
        return "dns id=0x%04x" % int(self.id)
