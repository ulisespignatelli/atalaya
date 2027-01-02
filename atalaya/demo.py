"""Demo: una distribuidora ficticia, su arquitectura declarada y dos capturas sintéticas."""
import json
import os

from . import demo_traffic as traffic
from .detect import load_rules, run_rules
from .detect.store import normalize
from .process import load_invariants, run_invariants
from .process import synth
from .process.store import normalize as normalize_physical
from .access.demo import config as access_config, seed as seed_access
from .actions.demo import config as actions_config, seed as seed_actions
from .incidents.demo import config as incidents_config, seed as seed_incidents
from .risk.demo import config as risk_config, seed as seed_risk, seed_history as seed_risk_history
from .engines import run_engines
from .grid import available as pandapower_available
from .importers import import_architecture, import_capture, import_functions, import_process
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

_LN = {"r_ohm_per_km": 0.25, "x_ohm_per_km": 0.12, "c_nf_per_km": 10}


def _line(lid, a, b, km, max_ka):
    return dict({"id": lid, "from": a, "to": b, "length_km": km, "max_i_ka": max_ka}, **_LN)


# Red eléctrica ficticia de la distribuidora y qué equipo opera cada elemento (etapa 2).
PROCESS = {
    "kind": "power",
    "grid": {
        "schema": "atalaya.grid/1", "name": "Red de media tensión (ficticia)",
        "buses": [{"id": "ET", "vn_kv": 132}, {"id": "MT", "vn_kv": 13.2},
                  {"id": "B-BOMBEO-1", "vn_kv": 13.2}, {"id": "B-BOMBEO-2", "vn_kv": 13.2},
                  {"id": "B-FILTRADO", "vn_kv": 13.2}, {"id": "B-DOSIF", "vn_kv": 13.2},
                  {"id": "B-TANQUE", "vn_kv": 13.2}],
        "ext_grids": [{"id": "red-externa", "bus": "ET"}],
        "trafos": [{"id": "T1", "hv": "ET", "lv": "MT", "sn_mva": 16, "vn_hv_kv": 132,
                    "vn_lv_kv": 13.2, "vk_percent": 10.5, "vkr_percent": 0.5}],
        "lines": [_line("L1", "MT", "B-BOMBEO-1", 4, 0.22), _line("L2", "MT", "B-BOMBEO-2", 4, 0.22),
                  _line("L-ENLACE", "B-BOMBEO-1", "B-BOMBEO-2", 1, 0.18),
                  _line("L3", "MT", "B-FILTRADO", 3, 0.25), _line("L4", "MT", "B-DOSIF", 2, 0.20),
                  _line("L5", "MT", "B-TANQUE", 6, 0.20)],
        "loads": [{"id": "bombeo-1", "bus": "B-BOMBEO-1", "p_mw": 2.4, "q_mvar": 1.0},
                  {"id": "bombeo-2", "bus": "B-BOMBEO-2", "p_mw": 2.4, "q_mvar": 1.0},
                  {"id": "filtrado", "bus": "B-FILTRADO", "p_mw": 1.5, "q_mvar": 0.6},
                  {"id": "dosificacion", "bus": "B-DOSIF", "p_mw": 0.6, "q_mvar": 0.2},
                  {"id": "tanque", "bus": "B-TANQUE", "p_mw": 0.4, "q_mvar": 0.15}],
    },
    "bindings": [
        {"asset": "subestacion", "trips": ["trafo:T1"], "note": "Interruptor general de la subestación"},
        {"asset": "plc-1", "trips": ["line:L1"], "note": "Interruptor del alimentador de bombeo 1"},
        {"asset": "plc-2", "trips": ["line:L2"], "note": "Interruptor del alimentador de bombeo 2"},
        {"asset": "plc-s7", "trips": ["line:L3", "load:filtrado"]},
        {"asset": "plc-logix", "trips": ["line:L4", "load:dosificacion"]},
        {"asset": "rtu-1", "trips": ["line:L5", "load:tanque"]},
    ],
}


# Funciones de la planta: de qué depende cada una y cómo se recupera (etapa 3).
FUNCTIONS = [
    {"id": "energia", "name": "Telecontrol de la subestación", "criticality": "high",
     "requires": {"assets": ["subestacion"], "flows": ["gateway>subestacion:2404"]},
     "manual_fallback": True, "fallback_note": "Maniobras en la subestación, con personal en sitio.",
     "rto_minutes": 60, "recovery_minutes": 25},
    {"id": "bombeo", "name": "Bombeo de agua", "criticality": "high",
     "requires": {"assets": ["plc-1", "plc-2"], "flows": ["hmi>plc-1:502", "hmi>plc-2:502"]},
     "manual_fallback": True, "fallback_note": "Arranque y parada desde la botonera local de cada bomba.",
     "depends_on": ["energia"], "rto_minutes": 120, "recovery_minutes": 30},
    {"id": "filtrado", "name": "Filtrado", "criticality": "medium",
     "requires": {"assets": ["plc-s7"]}, "depends_on": ["energia"],
     "rto_minutes": 180, "recovery_minutes": 40},
    {"id": "dosificacion", "name": "Dosificación", "criticality": "high",
     "requires": {"assets": ["plc-logix"], "flows": ["hmi>plc-logix:44818"]},
     "manual_fallback": True, "fallback_note": "Dosificación manual con la planilla de caudales.",
     "depends_on": ["filtrado"], "rto_minutes": 90, "recovery_minutes": 20},
    {"id": "telemetria", "name": "Telemetría del tanque", "criticality": "medium",
     "requires": {"assets": ["scada", "rtu-1"], "flows": ["scada>rtu-1:20000"]},
     "manual_fallback": True, "fallback_note": "Lectura manual del nivel dos veces por turno.",
     "rto_minutes": 60, "recovery_minutes": 20},
    {"id": "reportes", "name": "Reportes comerciales", "criticality": "low",
     "requires": {"assets": ["erp"]}, "rto_minutes": 480, "recovery_minutes": 120},
]


def build(out_dir, lang="es", log=print):
    os.makedirs(out_dir, exist_ok=True)
    arch = os.path.join(out_dir, "architecture.json")
    with open(arch, "w", encoding="utf-8") as f:
        json.dump(ARCHITECTURE, f, indent=2, ensure_ascii=False)
    proc = os.path.join(out_dir, "process.json")
    with open(proc, "w", encoding="utf-8") as f:
        json.dump(PROCESS, f, indent=2, ensure_ascii=False)
    funcs = os.path.join(out_dir, "functions.json")
    with open(funcs, "w", encoding="utf-8") as f:
        json.dump(FUNCTIONS, f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "access.json"), "w", encoding="utf-8") as f:
        json.dump(access_config(True), f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "actions.json"), "w", encoding="utf-8") as f:
        json.dump(actions_config(), f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "incidents.json"), "w", encoding="utf-8") as f:
        json.dump(incidents_config(), f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "risk.json"), "w", encoding="utf-8") as f:
        json.dump(risk_config(), f, indent=2, ensure_ascii=False)
    with_process = pandapower_available()
    if not with_process:
        log("pandapower no está instalado: el demo omite las consecuencias físicas "
            "(pip install \"atalaya[consequence]\").")
    rules = load_rules(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules"))
    invariants = load_invariants(os.path.join(os.path.dirname(os.path.abspath(__file__)), "invariants",
                                              "feeder.inv.json"))
    pdir = os.path.join(out_dir, "process")
    os.makedirs(pdir, exist_ok=True)
    series = {"baseline": os.path.join(pdir, "feeder-normal.csv"), "incident": os.path.join(pdir, "feeder-attack.csv")}
    synth.write_csv(series["baseline"], seed=3, hours=6, attacks=False)
    synth.write_csv(series["incident"], seed=2, hours=6, attacks=True)
    summary, base_info = {}, None
    for name, cap in (("baseline", traffic.baseline()), ("incident", traffic.incident())):
        pcap = os.path.join(out_dir, f"{name}.pcap")
        cap.write(pcap)
        model = Model()
        import_architecture(arch, model)
        import_capture([pcap], model)
        import_functions(funcs, model)
        if with_process:
            import_process(proc, model)
        model.assign_zones()
        model.infer_levels()
        model.detections = normalize(run_rules(rules, [pcap], model))
        model.physical = normalize_physical(run_invariants(invariants, [series[name]], time_col="time_s",
                                                           label_col="attack"))
        seed_access(model, name == "incident", out_dir)
        seed_actions(model, name == "incident")
        seed_incidents(model, name == "incident")
        seed_risk(model)
        results = run_engines(model)
        if name == "baseline":
            from .risk.score import build as build_risk
            base_info = build_risk(model, results)
        elif base_info is not None:
            seed_risk_history(model, base_info, 1700000600.0)  # fotos anteriores: la tendencia se ve contra la línea base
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
