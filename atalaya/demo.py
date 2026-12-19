"""Demo: una distribuidora ficticia, su arquitectura declarada y dos capturas sintéticas."""
import json
import os

from . import demo_traffic as traffic
from .engines import run_engines
from .importers import import_architecture, import_capture
from .model import Model
from .render import write_outputs

ARCHITECTURE = {
    "meta": {"title": "Distribuidora de ejemplo (ficticia)"},
    "zones": [
        {"id": "EMP", "name": "Empresa", "purdue": "Nivel 4", "cidrs": ["10.10.0.0/24"]},
        {"id": "DMZ", "name": "DMZ industrial", "purdue": "Nivel 3.5"},
        {"id": "SUP", "name": "Supervisión", "purdue": "Nivel 2", "cidrs": ["10.10.1.0/24"]},
        {"id": "CTRL", "name": "Control", "purdue": "Nivel 1", "cidrs": ["10.10.2.0/24"]},
        {"id": "SUBE", "name": "Subestación", "purdue": "Niveles 0-1", "cidrs": ["10.10.3.0/24"]},
    ],
    "assets": [
        {"id": "erp", "name": "ERP", "zone": "EMP", "type": "Servidor corporativo", "ip": "10.10.0.5"},
        {"id": "gateway", "name": "Pasarela de datos", "zone": "DMZ", "type": "Pasarela de protocolo", "ip": "10.10.1.30"},
        {"id": "hmi", "name": "HMI sala", "zone": "SUP", "type": "HMI", "ip": "10.10.1.10"},
        {"id": "scada", "name": "SCADA", "zone": "SUP", "type": "Servidor SCADA", "ip": "10.10.1.20"},
        {"id": "eng-ws", "name": "Estación de ingeniería", "zone": "SUP", "type": "PC de ingeniería", "ip": "10.10.1.50"},
        {"id": "plc-1", "name": "PLC bombeo 1", "zone": "CTRL", "type": "PLC", "ip": "10.10.2.21"},
        {"id": "plc-2", "name": "PLC bombeo 2", "zone": "CTRL", "type": "PLC", "ip": "10.10.2.22"},
        {"id": "plc-s7", "name": "PLC filtrado", "zone": "CTRL", "type": "PLC", "ip": "10.10.2.30"},
        {"id": "plc-logix", "name": "PLC dosificación", "zone": "CTRL", "type": "PLC", "ip": "10.10.2.40"},
        {"id": "rtu-1", "name": "RTU tanque", "zone": "SUBE", "type": "RTU", "ip": "10.10.3.5"},
        {"id": "subestacion", "name": "Subestación 1", "zone": "SUBE", "type": "IED", "ip": "10.10.3.10"},
    ],
    "conduits": [
        {"id": "C1", "from": "SUP", "to": "DMZ", "protocol": "OPC UA", "port": 4840, "purpose": "HMI consulta la pasarela"},
        {"id": "C2", "from": "DMZ", "to": "CTRL", "protocol": "Modbus", "port": 502, "purpose": "La pasarela lee los PLC"},
        {"id": "C3", "from": "SUP", "to": "CTRL", "protocol": "Modbus", "port": 502, "purpose": "Supervisión de bombeo"},
        {"id": "C4", "from": "SUP", "to": "CTRL", "protocol": "S7comm", "port": 102, "purpose": "Programación y operación"},
        {"id": "C5", "from": "SUP", "to": "CTRL", "protocol": "EtherNet/IP", "port": 44818, "purpose": "Dosificación"},
        {"id": "C6", "from": "SUP", "to": "SUBE", "protocol": "DNP3", "port": 20000, "purpose": "Telemetría de la RTU"},
        {"id": "C7", "from": "DMZ", "to": "SUBE", "protocol": "IEC 104", "port": 2404, "purpose": "Telecontrol"},
    ],
    "flows": [
        {"id": "F1", "src": "hmi", "dst": "plc-1", "protocol": "Modbus", "port": 502},
        {"id": "F2", "src": "hmi", "dst": "plc-2", "protocol": "Modbus", "port": 502},
        {"id": "F3", "src": "hmi", "dst": "plc-logix", "protocol": "EtherNet/IP", "port": 44818},
        {"id": "F4", "src": "scada", "dst": "rtu-1", "protocol": "DNP3", "port": 20000},
        {"id": "F5", "src": "gateway", "dst": "plc-1", "protocol": "Modbus", "port": 502},
        {"id": "F6", "src": "hmi", "dst": "gateway", "protocol": "OPC UA", "port": 4840},
        {"id": "F7", "src": "gateway", "dst": "subestacion", "protocol": "IEC 104", "port": 2404},
        {"id": "F8", "src": "eng-ws", "dst": "plc-1", "protocol": "Modbus", "port": 502},
        {"id": "F9", "src": "eng-ws", "dst": "plc-s7", "protocol": "S7comm", "port": 102},
    ],
}


def build(out_dir, lang="es", log=print):
    os.makedirs(out_dir, exist_ok=True)
    arch = os.path.join(out_dir, "architecture.json")
    with open(arch, "w", encoding="utf-8") as f:
        json.dump(ARCHITECTURE, f, indent=2, ensure_ascii=False)
    summary = {}
    for name, cap in (("baseline", traffic.baseline()), ("incident", traffic.incident())):
        pcap = os.path.join(out_dir, f"{name}.pcap")
        cap.write(pcap)
        model = Model()
        import_architecture(arch, model)
        import_capture([pcap], model)
        model.assign_zones()
        model.infer_levels()
        results = run_engines(model)
        sub = os.path.join(out_dir, name)
        model.save(os.path.join(out_dir, f"{name}-model.json"))
        write_outputs(model, results, sub, lang)
        counts = {s: sum(1 for fs in results.values() for f in fs if f.severity == s)
                  for s in ("high", "medium", "low", "info")}
        summary[name] = counts
        log(f"{name}: {len(model.assets)} activos, {len(model.flows)} flujos, hallazgos {counts}")
    log(f"\nAbrí {os.path.join(out_dir, 'incident', 'report.html')} en el navegador.")
    return summary
