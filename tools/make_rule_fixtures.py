"""Genera las capturas y el modelo de prueba de las reglas incluidas (todo sintético y ficticio).

Uso: python tools/make_rule_fixtures.py
Escribe en atalaya/rules/captures/. Es determinista: volver a correrlo da los mismos archivos.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from atalaya import demo_traffic as t  # noqa: E402
from atalaya.demo import ARCHITECTURE  # noqa: E402
from atalaya.importers.architecture import import_architecture  # noqa: E402
from atalaya.model import Model  # noqa: E402

OUT = os.path.join(ROOT, "atalaya", "rules", "captures")


def critical_from_engineering():
    """La estación de ingeniería descarga y reinicia a propósito: no debe alertar."""
    cap = t.Capture()
    cap.exchange(1.0, t.ENG_WS, t.S7_PLC, 102, t.s7_job(0x1A), t.s7_ack(), sport=43000)
    cap.exchange(2.0, t.ENG_WS, t.S7_PLC, 102, t.s7_job(0x28, 2), t.s7_ack(2), sport=43000)
    cap.exchange(3.0, t.ENG_WS, t.S7_PLC, 102, t.s7_job(0x29, 3), t.s7_ack(3), sport=43000)
    return cap


def modbus_burst():
    """Seis escrituras Modbus en dos segundos desde la estación de ingeniería (equipo conocido)."""
    cap = t.Capture()
    for k in range(6):
        cap.exchange(1.0 + k * 0.3, t.ENG_WS, t.PLC1, 502,
                     modbus_write(3000 + k), modbus_write(3000 + k), sport=43100)
    return cap


def modbus_write(tid):
    return t.modbus(tid, 6, b"\x00\x08\x01\xf4")


def dnp3_restart():
    cap = t.Capture()
    cap.exchange(1.0, t.SCADA, t.RTU, 20000, t.dnp3(13), t.dnp3(129, 10, 1, False), sport=43200)
    cap.exchange(2.0, t.SCADA, t.RTU, 20000, t.dnp3(1), t.dnp3(129, 10, 1, False), sport=43200)
    return cap


def iec104_scada_command():
    cap = t.Capture()
    cap.exchange(1.0, t.SCADA, t.SUBSTATION, 2404, t.iec104(45, 1), t.iec104(45, 1), sport=43300)
    return cap


def main():
    os.makedirs(OUT, exist_ok=True)
    files = {
        "benign.pcap": t.baseline(),
        "incident.pcap": t.incident(),
        "engineering-critical.pcap": critical_from_engineering(),
        "modbus-burst.pcap": modbus_burst(),
        "dnp3-restart.pcap": dnp3_restart(),
        "iec104-scada-command.pcap": iec104_scada_command(),
    }
    for name, cap in files.items():
        n = cap.write(os.path.join(OUT, name))
        print(f"{name}: {n} paquetes")
    model = Model()
    import_architecture_dict(model)
    model.assign_zones()
    model.infer_levels()
    model.save(os.path.join(OUT, "planta.json"))
    print("planta.json:", len(model.assets), "activos declarados")


def import_architecture_dict(model):
    import json
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "architecture.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(ARCHITECTURE, f)
        import_architecture(p, model)


if __name__ == "__main__":
    main()
