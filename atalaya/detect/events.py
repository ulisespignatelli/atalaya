"""Eventos de red para las reglas de detección: salen de una captura, sin enviar nada.

De cada paquete de un protocolo industrial conocido se conserva solo lo que una regla puede
necesitar: quién habla con quién, el protocolo, la función y si el mensaje cambia estado. Solo se
miran los mensajes del cliente al servidor, que es donde viajan las órdenes. Los intentos de
conexión (SYN sin ACK) son eventos aparte, para detectar sondeos.
"""
import os
from dataclasses import dataclass

from ..capture.pcap import iter_packets
from ..capture.protocols import CRITICAL_FUNCTIONS, classify, inspect

REQUEST, CONNECT = "request", "connect"
MAX_EVENTS = 5_000_000  # tope por ejecución: una captura enorme no debe agotar el tiempo


@dataclass
class Event:
    ts: float
    kind: str
    src_ip: str
    dst_ip: str
    sport: int
    port: int          # puerto del servidor
    transport: str
    protocol: str
    function: str
    state_changing: bool
    critical: bool
    capture: str


def iter_events(path):
    """Itera los eventos de una captura PCAP/PCAPNG, en el orden en que aparecen."""
    name = os.path.basename(path)
    n = 0
    for pkt in iter_packets(path):
        cls = classify(pkt)
        if cls is None:
            continue
        protocol, port, client_is_src = cls
        if not client_is_src:
            continue
        transport = "tcp" if pkt.proto == 6 else "udp"
        if pkt.proto == 6 and (pkt.tcp_flags & 0x12) == 0x02:
            ev = Event(pkt.ts, CONNECT, pkt.src_ip, pkt.dst_ip, pkt.sport, port, transport,
                       protocol, "", False, False, name)
        elif pkt.payload:
            res = inspect(protocol, pkt.payload, True)
            fn, changes = res if res else ("", False)
            ev = Event(pkt.ts, REQUEST, pkt.src_ip, pkt.dst_ip, pkt.sport, port, transport,
                       protocol, fn, bool(changes), fn in CRITICAL_FUNCTIONS, name)
        else:
            continue
        n += 1
        if n > MAX_EVENTS:
            return
        yield ev
