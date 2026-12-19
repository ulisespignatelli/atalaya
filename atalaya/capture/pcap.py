"""Lector mínimo de PCAP y PCAPNG en Python puro (sin dependencias).

Solo extrae lo necesario para un inventario pasivo: Ethernet / Linux cooked /
IP crudo -> IPv4 -> TCP o UDP. IPv6 y fragmentos no iniciales se ignoran.
"""
import struct
from dataclasses import dataclass


class PcapError(Exception):
    """El archivo no es un PCAP/PCAPNG válido."""


@dataclass
class Packet:
    ts: float
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    proto: int  # 6 = TCP, 17 = UDP
    sport: int
    dport: int
    payload: bytes
    length: int
    tcp_flags: int = 0


def _mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def parse_frame(data, linktype, ts, wirelen):
    """Devuelve un Packet o None si la trama no es IPv4 TCP/UDP."""
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            return None
        smac, dmac = _mac(data[6:12]), _mac(data[0:6])
        ethertype = struct.unpack("!H", data[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:
            ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
    elif linktype == 113:  # Linux cooked capture
        if len(data) < 16:
            return None
        ethertype = struct.unpack("!H", data[14:16])[0]
        off, smac, dmac = 16, "", ""
    elif linktype in (101, 228):  # IP crudo
        ethertype, off, smac, dmac = 0x0800, 0, "", ""
    else:
        return None

    if ethertype != 0x0800 or len(data) < off + 20:
        return None
    ip = data[off:]
    if ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl:
        return None
    total = struct.unpack("!H", ip[2:4])[0]
    if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:  # fragmento no inicial
        return None
    proto = ip[9]
    if proto not in (6, 17):
        return None
    src_ip = ".".join(str(b) for b in ip[12:16])
    dst_ip = ".".join(str(b) for b in ip[16:20])
    end = min(total, len(ip)) if total >= ihl else len(ip)
    l4 = ip[ihl:end]

    flags = 0
    if proto == 6:
        if len(l4) < 20:
            return None
        sport, dport = struct.unpack("!HH", l4[0:4])
        doff = (l4[12] >> 4) * 4
        if doff < 20 or len(l4) < doff:
            return None
        flags = l4[13]
        payload = l4[doff:]
    else:
        if len(l4) < 8:
            return None
        sport, dport = struct.unpack("!HH", l4[0:4])
        payload = l4[8:]
    return Packet(ts, smac, dmac, src_ip, dst_ip, proto, sport, dport,
                  bytes(payload), wirelen, flags)


_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


def _iter_pcap(f):
    magic = f.read(4)
    if magic not in _PCAP_MAGICS:
        raise PcapError("formato no reconocido (ni PCAP ni PCAPNG)")
    end, res = _PCAP_MAGICS[magic]
    header = f.read(20)
    if len(header) < 20:
        raise PcapError("cabecera PCAP truncada")
    linktype = struct.unpack(end + "HHiIII", header)[5]
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, caplen, origlen = struct.unpack(end + "IIII", rec)
        if caplen > 0x4000000:
            raise PcapError("registro con tamaño inválido")
        data = f.read(caplen)
        if len(data) < caplen:
            return
        pkt = parse_frame(data, linktype, sec + frac * res, origlen)
        if pkt:
            yield pkt


def _iter_pcapng(f):
    end = "<"
    ifaces = []
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        if head[:4] == b"\x0a\x0d\x0d\x0a":  # Section Header Block
            bom = f.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                end = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                end = ">"
            else:
                raise PcapError("PCAPNG con orden de bytes inválido")
            blen = struct.unpack(end + "I", head[4:8])[0]
            if blen < 12 or blen > 0x10000000:
                raise PcapError("bloque PCAPNG inválido")
            f.read(blen - 12)
            ifaces = []
            continue
        btype, blen = struct.unpack(end + "II", head)
        if blen < 12 or blen > 0x10000000:
            raise PcapError("bloque PCAPNG inválido")
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1 and len(body) >= 8:  # Interface Description
            linktype = struct.unpack(end + "H", body[0:2])[0]
            tsres = 1e-6
            opts, i = body[8:], 0
            while i + 4 <= len(opts):
                code, olen = struct.unpack(end + "HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = opts[i + 4]
                    tsres = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                i += 4 + ((olen + 3) // 4) * 4
            ifaces.append((linktype, tsres))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet
            ifid, hi, lo, caplen, origlen = struct.unpack(end + "IIIII", body[:20])
            if ifid >= len(ifaces):
                continue
            linktype, tsres = ifaces[ifid]
            pkt = parse_frame(body[20:20 + caplen], linktype,
                              ((hi << 32) | lo) * tsres, origlen)
            if pkt:
                yield pkt


def iter_packets(path):
    """Itera los paquetes IPv4 TCP/UDP de un archivo PCAP o PCAPNG."""
    with open(path, "rb") as f:
        head = f.read(4)
        if len(head) < 4:
            raise PcapError("archivo vacío")
        f.seek(0)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng(f)
        else:
            yield from _iter_pcap(f)
