"""Identificación de protocolos industriales y lectura de funciones.

La inspección es de mejor esfuerzo y solo mira el primer mensaje de cada
segmento TCP/UDP. Se mira únicamente el sentido cliente -> servidor, que es
donde viajan las órdenes. Nunca se envía tráfico: todo es análisis pasivo.
"""

TCP_PORTS = {
    502: "modbus",
    102: "s7comm",
    20000: "dnp3",
    44818: "enip",
    2404: "iec104",
    4840: "opcua",
}
UDP_PORTS = {
    47808: "bacnet",
    44818: "enip",
    20000: "dnp3",
}

PROTOCOL_LABELS = {
    "modbus": "Modbus/TCP",
    "s7comm": "S7comm (Siemens)",
    "dnp3": "DNP3",
    "enip": "EtherNet/IP (CIP)",
    "iec104": "IEC 60870-5-104",
    "opcua": "OPC UA",
    "bacnet": "BACnet/IP",
}

# Protocolos que, en su forma estándar, no autentican ni cifran.
CLEARTEXT_BY_DESIGN = {"modbus", "s7comm", "dnp3", "enip", "iec104", "bacnet"}

MODBUS_FUNCS = {
    1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
    4: "Read Input Registers", 5: "Write Single Coil",
    6: "Write Single Register", 8: "Diagnostics", 15: "Write Multiple Coils",
    16: "Write Multiple Registers", 22: "Mask Write Register",
    23: "Read/Write Multiple Registers", 43: "Read Device Identification",
}
MODBUS_STATE_CHANGING = {5, 6, 15, 16, 22, 23}

S7_FUNCS = {
    0x04: "Read Var", 0x05: "Write Var", 0x1A: "Request Download",
    0x1B: "Download Block", 0x1C: "Download Ended", 0x1D: "Start Upload",
    0x1E: "Upload", 0x1F: "End Upload", 0x28: "PLC Control",
    0x29: "PLC Stop", 0xF0: "Setup Communication",
}
S7_STATE_CHANGING = {0x05, 0x1A, 0x1B, 0x1C, 0x28, 0x29}

DNP3_FUNCS = {
    0: "Confirm", 1: "Read", 2: "Write", 3: "Select", 4: "Operate",
    5: "Direct Operate", 6: "Direct Operate No Ack", 13: "Cold Restart",
    14: "Warm Restart", 18: "Stop Application", 20: "Enable Unsolicited",
    21: "Disable Unsolicited",
}
DNP3_STATE_CHANGING = {2, 3, 4, 5, 6, 13, 14, 18}

IEC104_TYPES = {
    45: "Single Command", 46: "Double Command", 47: "Regulating Step Command",
    48: "Setpoint Normalized", 49: "Setpoint Scaled", 50: "Setpoint Float",
    51: "Bitstring Command", 100: "Interrogation", 103: "Clock Sync",
}
IEC104_STATE_CHANGING = set(range(45, 52)) | set(range(58, 65))

ENIP_COMMANDS = {
    0x63: "List Identity", 0x65: "Register Session",
    0x66: "Unregister Session", 0x6F: "Send RR Data", 0x70: "Send Unit Data",
}

OPCUA_MESSAGES = {
    b"HEL": "Hello", b"OPN": "OpenSecureChannel", b"MSG": "Message",
    b"CLO": "CloseSecureChannel",
}

# Funciones que modifican la lógica, detienen o reinician el equipo.
CRITICAL_FUNCTIONS = {
    "PLC Control", "PLC Stop", "Request Download", "Download Block",
    "Download Ended", "Cold Restart", "Warm Restart", "Stop Application",
}


def classify(pkt):
    """Devuelve (protocolo, puerto_servidor, cliente_es_origen) o None."""
    ports = TCP_PORTS if pkt.proto == 6 else UDP_PORTS
    if pkt.dport in ports:
        return ports[pkt.dport], pkt.dport, True
    if pkt.sport in ports:
        return ports[pkt.sport], pkt.sport, False
    return None


def _modbus(p):
    if len(p) < 8:
        return None
    pid = int.from_bytes(p[2:4], "big")
    length = int.from_bytes(p[4:6], "big")
    if pid != 0 or length != len(p) - 6:
        return None
    fc = p[7]
    return MODBUS_FUNCS.get(fc, f"Function {fc}"), fc in MODBUS_STATE_CHANGING


def _s7(p):
    # TPKT (4) + COTP DT (3) + cabecera S7: protocolo 0x32, tipo 1 = Job
    if len(p) < 18 or p[0] != 3 or p[5] != 0xF0 or p[7] != 0x32 or p[8] != 1:
        return None
    fc = p[17]
    return S7_FUNCS.get(fc, f"Function 0x{fc:02x}"), fc in S7_STATE_CHANGING


def _dnp3(p):
    # Enlace (10) + transporte (1) + control de aplicación (1) + función (1)
    if len(p) < 13 or p[0:2] != b"\x05\x64":
        return None
    fc = p[12]
    return DNP3_FUNCS.get(fc, f"Function {fc}"), fc in DNP3_STATE_CHANGING


def _iec104(p):
    if len(p) < 7 or p[0] != 0x68 or p[2] & 1:  # solo formato I
        return None
    tid = p[6]
    return IEC104_TYPES.get(tid, f"Type {tid}"), tid in IEC104_STATE_CHANGING


def _enip(p):
    if len(p) < 24:
        return None
    cmd = int.from_bytes(p[0:2], "little")
    return (ENIP_COMMANDS[cmd], False) if cmd in ENIP_COMMANDS else None


def _opcua(p):
    name = OPCUA_MESSAGES.get(bytes(p[:3]))
    return (name, False) if name else None


_INSPECTORS = {
    "modbus": _modbus, "s7comm": _s7, "dnp3": _dnp3,
    "iec104": _iec104, "enip": _enip, "opcua": _opcua,
}


def inspect(proto, payload, from_client):
    """Devuelve (nombre_de_función, cambia_estado) o None."""
    if not from_client or not payload:
        return None
    fn = _INSPECTORS.get(proto)
    return fn(payload) if fn else None


_ALIASES = (("ethernet/ip", "enip"), ("enip", "enip"), ("cip", "enip"), ("modbus", "modbus"), ("dnp3", "dnp3"),
            ("s7", "s7comm"), ("104", "iec104"), ("opcua", "opcua"), ("opc", "opcua"), ("bacnet", "bacnet"))


def canonical_protocol(name):
    """Nombre de protocolo como lo usan las capturas ('IEC 104' -> 'iec104'); lo desconocido se devuelve en minúsculas."""
    raw = str(name or "").strip().lower()
    n = "".join(ch for ch in raw if ch.isalnum() or ch == "/")
    for frag, proto in _ALIASES:
        if frag in n:
            return proto
    return raw
