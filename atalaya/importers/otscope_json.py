"""Importa el JSON que genera OTScope (`otscope.py captura.pcap --json salida.json`).

Claves usadas: dispositivos [{ip, protocolos}] y hallazgos [{severidad, protocolo,
titulo, origen, destino}]. El informe de OTScope solo incluye las conversaciones que
generaron un hallazgo, así que los flujos que se derivan de acá son parciales.
"""
import ipaddress
import json
import os

from ..model import ModelError, slug

# (fragmento del nombre del protocolo, puerto por defecto, id de protocolo)
_PROTOCOLS = [
    ("modbus", 502, "modbus"), ("dnp3", 20000, "dnp3"), ("s7", 102, "s7comm"),
    ("ethernet/ip", 44818, "enip"), ("cip", 44818, "enip"), ("104", 2404, "iec104"),
    ("opc", 4840, "opcua"), ("bacnet", 47808, "bacnet"),
]


def _guess(name):
    n = (name or "").lower()
    for frag, port, proto in _PROTOCOLS:
        if frag in n:
            return port, proto
    return 0, slug(name) if name else ""


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except (ValueError, TypeError):
        return False


def import_otscope_json(path, model):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        source = f"otscope:{os.path.basename(path)}"
        warnings = ["El JSON de OTScope solo trae conversaciones con hallazgos: los flujos son "
                    "parciales. Para el inventario completo de flujos importá el PCAP."]
        for dev in d.get("dispositivos", []):
            ip = dev.get("ip")
            if not _is_ip(ip):
                warnings.append(f"Dispositivo {ip!r} no es una IP (¿tráfico de capa 2?), se omite")
                continue
            protos = [_guess(p)[1] for p in dev.get("protocolos", [])]
            model.upsert_asset(ip=ip, source=source, protocols=protos)
        for h in d.get("hallazgos", []):
            o, dst = h.get("origen"), h.get("destino")
            if not (_is_ip(o) and _is_ip(dst)):
                continue
            port, proto = _guess(h.get("protocolo"))
            s = model.upsert_asset(ip=o, source=source)
            t = model.upsert_asset(ip=dst, source=source)
            model.upsert_flow(s, t, port, "tcp", protocol=proto, observed=True, source=source,
                              external_findings=[{"source": "otscope",
                                                  "severity": h.get("severidad", ""),
                                                  "title": h.get("titulo", "")}])
        return warnings
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ModelError(f"JSON de OTScope mal formado en {path}: {exc!r}") from exc
