"""Tráfico industrial SINTÉTICO para la demo y las pruebas de Atalaya.

Escribe archivos PCAP con una planta ficticia (agua + subestación). No hay
datos reales ni de ningún cliente. Los checksums no se calculan: el lector de
Atalaya no los valida.
"""
import socket
import struct

BASE_TS = 1_700_000_000.0

# Planta ficticia ---------------------------------------------------------
HMI = ("10.10.1.10", "02:00:00:00:01:10")
SCADA = ("10.10.1.20", "02:00:00:00:01:20")
GATEWAY = ("10.10.1.30", "00:90:e8:11:22:30")       # prefijo tipo Moxa
ENG_WS = ("10.10.1.50", "02:00:00:00:01:50")
PLC1 = ("10.10.2.21", "00:80:f4:01:02:21")           # prefijo tipo Schneider
PLC2 = ("10.10.2.22", "00:80:f4:01:02:22")
S7_PLC = ("10.10.2.30", "00:1b:1b:aa:bb:30")         # prefijo tipo Siemens
LOGIX = ("10.10.2.40", "00:00:bc:11:22:40")          # prefijo tipo Rockwell
RTU = ("10.10.3.5", "02:00:00:00:03:05")
SUBSTATION = ("10.10.3.10", "02:00:00:00:03:10")
ROGUE = ("10.10.1.99", "02:00:00:00:01:99")
EXTERNAL = ("93.184.216.34", "02:00:00:00:00:01")   # IP pública de ejemplo


def _frame(src, dst, sport, dport, payload=b"", proto=6, flags=0x18):
    eth = (bytes.fromhex(dst[1].replace(":", "")) +
           bytes.fromhex(src[1].replace(":", "")) + b"\x08\x00")
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags,
                         65535, 0, 0) + payload
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0x4000, 64,
                     proto, 0, socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    return eth + ip + l4


# Constructores de mensajes -------------------------------------------------
def modbus(tid, fc, data, uid=1):
    return struct.pack("!HHHBB", tid, 0, len(data) + 2, uid, fc) + data


def s7_job(fn, pduref=1):
    param = bytes([fn, 1]) + b"\x12\x0a\x10\x02\x00\x01\x00\x01\x84\x00\x00\x00"
    s7 = b"\x32\x01\x00\x00" + struct.pack("!HHH", pduref, len(param), 0) + param
    cotp = b"\x02\xf0\x80"
    return b"\x03\x00" + struct.pack("!H", 4 + len(cotp) + len(s7)) + cotp + s7


def s7_ack(pduref=1):
    param = b"\x05\x01"
    s7 = b"\x32\x03\x00\x00" + struct.pack("!HHH", pduref, len(param), 0) + b"\x00\x00" + param
    cotp = b"\x02\xf0\x80"
    return b"\x03\x00" + struct.pack("!H", 4 + len(cotp) + len(s7)) + cotp + s7


def dnp3(fc, src=1, dst=10, master=True):
    ctrl = 0xC4 if master else 0x44
    objects = b"\x01\x02\x00\x00\x03"
    body = b"\xc0\xc1" + bytes([fc]) + objects
    return (b"\x05\x64" + bytes([5 + len(body), ctrl]) +
            struct.pack("<HH", dst, src) + b"\x00\x00" + body[:1] + body[1:])


def iec104(type_id, send_seq=0):
    asdu = bytes([type_id, 1, 6, 0, 1, 0, 1, 0, 0, 1])
    ctrl = struct.pack("<HH", send_seq << 1, 0)
    return b"\x68" + bytes([4 + len(asdu)]) + ctrl + asdu


def enip(command):
    return struct.pack("<HHII8sI", command, 0, 0, 0, b"\x00" * 8, 0)


def opcua(kind):
    return kind + b"F" + struct.pack("<I", 16) + b"\x00" * 4


class Capture:
    def __init__(self, start=BASE_TS):
        self.start = start
        self.records = []

    def at(self, t, frame):
        self.records.append((self.start + t, frame))

    def exchange(self, t, client, server, port, request, response=b"",
                 proto=6, sport=40000, rtt=0.002):
        self.at(t, _frame(client, server, sport, port, request, proto))
        if response is not None:
            self.at(t + rtt, _frame(server, client, port, sport, response, proto))

    def syn(self, t, client, server, port, sport=41000):
        self.at(t, _frame(client, server, sport, port, b"", 6, flags=0x02))

    def write(self, path):
        with open(path, "wb") as f:
            f.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
            for ts, frame in sorted(self.records, key=lambda r: r[0]):
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6),
                                    len(frame), len(frame)) + frame)
        return len(self.records)


def baseline(seconds=60):
    """Operación normal: sondeo, un cambio de consigna y una orden de operador."""
    cap = Capture()
    ok_regs = b"\x04\x00\x0a\x00\x0b\x00\x0c\x00\x0d"
    for i in range(seconds):
        t = float(i)
        cap.exchange(t, HMI, PLC1, 502, modbus(i, 3, b"\x00\x00\x00\x02"),
                     modbus(i, 3, ok_regs), sport=40001)
        cap.exchange(t + .1, HMI, PLC2, 502, modbus(i, 3, b"\x00\x00\x00\x02"),
                     modbus(i, 3, ok_regs), sport=40002)
        cap.exchange(t + .2, HMI, LOGIX, 44818, enip(0x6F), enip(0x6F), sport=40003)
        cap.exchange(t + .3, SCADA, RTU, 20000, dnp3(1), dnp3(129, 10, 1, False), sport=40004)
        if i % 5 == 0:
            cap.exchange(t + .4, GATEWAY, PLC1, 502, modbus(i, 4, b"\x00\x10\x00\x02"),
                         modbus(i, 4, ok_regs), sport=40005)
            cap.exchange(t + .5, HMI, GATEWAY, 4840, opcua(b"MSG"), opcua(b"MSG"), sport=40006)
        if i % 10 == 0:
            cap.exchange(t + .6, GATEWAY, SUBSTATION, 2404, iec104(100, i), iec104(100, i),
                         sport=40007)
    cap.exchange(20.0, ENG_WS, PLC1, 502, modbus(900, 6, b"\x00\x08\x01\xf4"),
                 modbus(900, 6, b"\x00\x08\x01\xf4"), sport=40010)
    cap.exchange(24.0, ENG_WS, S7_PLC, 102, s7_job(0xF0), s7_ack(), sport=40011)
    cap.exchange(25.0, ENG_WS, S7_PLC, 102, s7_job(0x05, 2), s7_ack(2), sport=40011)
    cap.exchange(30.0, GATEWAY, SUBSTATION, 2404, iec104(45, 99), iec104(45, 99), sport=40012)
    cap.exchange(40.0, SCADA, RTU, 20000, dnp3(5), dnp3(129, 10, 1, False), sport=40013)
    return cap


def incident():
    """La operación normal más un equipo nuevo, escrituras, parada y tráfico externo."""
    cap = baseline()
    t = 70.0
    for p in (502, 102, 20000):                      # sondeo sin respuesta
        cap.syn(t, ROGUE, PLC2, p, sport=41000 + p % 100)
        t += 0.5
    for k in range(3):                               # escrituras de un equipo desconocido
        cap.exchange(t, ROGUE, PLC1, 502,
                     modbus(2000 + k, 16, b"\x00\x08\x00\x02\x04\x03\xe8\x03\xe8"),
                     modbus(2000 + k, 16, b"\x00\x08\x00\x02"), sport=42000 + k)
        t += 0.2
    cap.exchange(t, ROGUE, S7_PLC, 102, s7_job(0xF0), s7_ack(), sport=42010)
    cap.exchange(t + 1, ROGUE, S7_PLC, 102, s7_job(0x29, 3), s7_ack(3), sport=42010)
    cap.exchange(t + 3, EXTERNAL, GATEWAY, 4840, opcua(b"HEL"), opcua(b"ACK"), sport=50505)
    return cap
