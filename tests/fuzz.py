import copy
"""Fuzzing: archivos corruptos o hostiles contra todos los lectores, motores, informe y runbook.

Uso: python tests/fuzz.py [iteraciones] [semilla]
Sale con código 1 si alguna entrada provoca algo que no sea un error esperado (ModelError, etc.).
Un problema acá es un fallo de robustez: la herramienta no debe caerse con un archivo mal formado.
"""
import json, os, random, sys, tempfile, traceback, warnings
warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from atalaya import demo, demo_traffic as traffic
from atalaya.cli import main
from atalaya.model import Model, ModelError
from atalaya.capture.pcap import PcapError
from atalaya.engines import run_engines
from atalaya.importers import import_capture, import_functions, import_process, import_architecture
from atalaya.render import render_html
from atalaya.runbook import build_scenario, render_runbook
random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
tmp = tempfile.mkdtemp()
EXPECTED = (ModelError, PcapError, OSError, KeyError, json.JSONDecodeError, ValueError)
bad = {}

def note(kind, exc):
    tb = traceback.extract_tb(exc.__traceback__)[-1]
    key = (kind, type(exc).__name__, str(exc)[:50], f"{os.path.basename(tb.filename)}:{tb.lineno}")
    bad[key] = bad.get(key, 0) + 1

def mutate_json(obj):
    s = json.dumps(obj)
    b = bytearray(s.encode())
    for _ in range(random.randint(1, 6)):
        i = random.randrange(len(b)); r = random.random()
        if r < .4: b[i] = random.choice(b'{}[]",:0123456789nul-')
        elif r < .7: del b[i]
        else: b.insert(i, random.choice(b'{}[]",:9-'))
    return bytes(b)

def typed_swap(obj, depth=0):
    """Cambia valores por otros tipos para probar validaciones."""
    junk = [None, 5, -1, 1e308, "x"*600, [], {}, [1], {"a":1}, True, "10.0.0.1", float("inf")]
    if isinstance(obj, dict):
        o = {k: typed_swap(v, depth+1) for k, v in obj.items()}
        if o and random.random() < .25:
            o[random.choice(list(o))] = random.choice(junk)
        return o
    if isinstance(obj, list):
        o = [typed_swap(v, depth+1) for v in obj]
        if o and random.random() < .25:
            o[random.randrange(len(o))] = random.choice(junk)
        return o
    return obj

d = tempfile.mkdtemp(); demo.build(d, log=lambda *_: None)
model_ok = json.load(open(f"{d}/incident-model.json"))
pcap = bytearray(open(f"{d}/incident.pcap","rb").read())

N = int(sys.argv[1]) if len(sys.argv) > 1 else 600
for n in range(N):
    # 1) modelo con tipos cambiados -> cargar, validar, correr motores, informe, runbook
    data = typed_swap(model_ok)
    try:
        m = Model(data); m.validate()
        res = run_engines(m); render_html(m, res)
        if m.assets and m.zones:
            render_runbook(m, build_scenario(m, zones=[next(iter(m.zones))]))
    except EXPECTED as e: pass
    except Exception as e: note("modelo-tipos", e)
    # 2) JSON de funciones / proceso corrompido
    for kind, obj, imp in (("functions", demo.FUNCTIONS, import_functions), ("process", demo.PROCESS, import_process)):
        p = os.path.join(tmp, kind + ".json"); open(p, "wb").write(mutate_json(obj if n % 2 else typed_swap(obj)))
        try:
            m = Model(); import_architecture(os.path.join(d, "architecture.json"), m) if os.path.exists(os.path.join(d,"architecture.json")) else None
            imp(p, m); m.validate(); run_engines(m)
        except EXPECTED as e: pass
        except Exception as e: note(kind, e)
    # 2b) arquitectura, OTScope y CSV corrompidos
    from atalaya.importers import import_assets_csv, import_rules_csv, import_otscope_json
    otscope = {"dispositivos": [{"ip": "10.0.0.1", "mac": "aa:bb:cc:00:00:01", "tipo": "PLC", "vendor": "X"}],
               "hallazgos": [{"id": "H1", "severidad": "alta", "origen": "10.0.0.1", "destino": "10.0.0.2", "puerto": 502}]}
    arch = json.load(open(os.path.join(d, "architecture.json"))) if os.path.exists(os.path.join(d, "architecture.json")) else demo.ARCHITECTURE
    for kind, obj, imp in (("architecture", arch, import_architecture), ("otscope", otscope, import_otscope_json)):
        p = os.path.join(tmp, kind + ".json"); open(p, "wb").write(mutate_json(obj if n % 2 else typed_swap(obj)))
        try:
            m = Model(); imp(p, m); m.assign_zones(); m.infer_levels(); m.validate(); run_engines(m); render_html(m, run_engines(m))
        except EXPECTED as e: pass
        except Exception as e: note(kind, e)
    csv_text = "name,ip,type,level,zone,criticality,notes\nPLC,10.0.0.5,PLC,1,CTRL,high,x\n"
    raw = bytearray(csv_text.encode())
    for _ in range(random.randint(1, 5)):
        raw[random.randrange(len(raw))] = random.randrange(256)
    for kind, imp in (("csv-assets", import_assets_csv), ("csv-rules", import_rules_csv)):
        p = os.path.join(tmp, kind + ".csv"); open(p, "wb").write(bytes(raw))
        try: imp(p, Model())
        except EXPECTED as e: pass
        except Exception as e: note(kind, e)
    # 3) PCAP corrupto
    b = bytearray(pcap)
    for _ in range(random.randint(1, 12)):
        i = random.randrange(len(b)); b[i] = random.randrange(256)
    if random.random() < .3: b = b[:random.randrange(len(b))]
    p = os.path.join(tmp, "x.pcap"); open(p, "wb").write(b)
    try:
        import_capture([p], Model())
    except EXPECTED as e: pass
    except Exception as e: note("pcap", e)

    # 4) reglas de detección corruptas (formato, tipos, valores hostiles) y capturas corruptas contra las reglas
    from atalaya.detect import load_rule_file, run_rules, load_rules
    rules_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "atalaya", "rules")
    if n == 0:
        builtin = load_rules(rules_dir)
        rule_files = [f for f in sorted(os.listdir(rules_dir)) if f.endswith(".rule.json")]
        planta = Model.load(os.path.join(rules_dir, "captures", "planta.json"))
        small = os.path.join(rules_dir, "captures", "incident.pcap")
    rf = random.choice(rule_files)
    rule_obj = json.load(open(os.path.join(rules_dir, rf), encoding="utf-8"))
    p = os.path.join(tmp, "f.rule.json"); open(p, "wb").write(mutate_json(rule_obj) if n % 2 else json.dumps(typed_swap(rule_obj)).encode())
    try:
        r = load_rule_file(p)
        run_rules([r], [small], planta)
    except EXPECTED as e: pass
    except Exception as e: note("regla", e)
    try:
        run_rules(builtin, [p2 for p2 in (os.path.join(tmp, "x.pcap"),)], planta)
    except EXPECTED as e: pass
    except Exception as e: note("pcap-vs-reglas", e)

    # 5) invariantes físicas corruptas y series CSV corruptas
    from atalaya.process import load_invariants, run_invariants, learn_invariants, synth
    inv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "atalaya", "invariants", "feeder.inv.json")
    if n == 0:
        inv_obj = json.load(open(inv_path, encoding="utf-8"))
        good_csv = os.path.join(tmp, "good.csv")
        cols, rows = synth.generate(1, 0.05, True)
        with open(good_csv, "w", encoding="utf-8") as fh:
            fh.write(",".join(cols) + "\n" + "\n".join(",".join(map(str, r)) for r in rows) + "\n")
        good_inv = load_invariants(inv_path)
    pi = os.path.join(tmp, "f.inv.json")
    open(pi, "wb").write(mutate_json(inv_obj) if n % 2 else json.dumps(typed_swap(inv_obj)).encode())
    try:
        run_invariants(load_invariants(pi), [good_csv], time_col="time_s", label_col="attack")
    except EXPECTED as e: pass
    except Exception as e: note("invariante", e)
    raw = bytearray(open(good_csv, "rb").read())
    for _ in range(random.randint(1, 30)):
        raw[random.randrange(len(raw))] = random.randrange(256)
    if random.random() < .3: raw = raw[:random.randrange(len(raw))]
    pc = os.path.join(tmp, "bad.csv"); open(pc, "wb").write(bytes(raw))
    try:
        run_invariants(good_inv, [pc], time_col=random.choice(["time_s", None, "nada"]), label_col=random.choice(["attack", None]))
    except EXPECTED as e: pass
    except Exception as e: note("serie-csv", e)
    try:
        learn_invariants(pc, time_col="time_s", exclude=("attack",), margin=random.choice([0, 0.1, 5, 9]))
    except EXPECTED as e: pass
    except Exception as e: note("aprender-csv", e)

    # 6) modelo completo (con detecciones, proceso físico y alcance de reglas) corrompido: cobertura y motores
    if n == 0:
        full_model = json.load(open(os.path.join(d, "incident-model.json"), encoding="utf-8"))
    if n % 4 == 0:  # los motores completos (con consecuencias) son lentos: una de cada cuatro
        p = os.path.join(tmp, "full.json")
        open(p, "wb").write(mutate_json(full_model) if n % 8 else json.dumps(typed_swap(full_model)).encode())
        try:
            m = Model.load(p); run_engines(m)
        except EXPECTED as e: pass
        except Exception as e: note("modelo-completo", e)

    # 7) acceso remoto corrompido: normalización, motor y informe no deben romper
    if n % 2 == 0:
        fm = copy.deepcopy(full_model)
        fm["remote_access"] = typed_swap(fm.get("remote_access", {}))
        p = os.path.join(tmp, "acc.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(fm, fh)
        try:
            m = Model.load(p); run_engines(m, ["access"])
        except EXPECTED as e: pass
        except Exception as e: note("acceso-remoto", e)

    # 8) acciones corruptas: normalización, motor (con sugerencias) e informe no deben romper
    if n % 2 == 1:
        fm = copy.deepcopy(full_model)
        fm["actions"] = typed_swap(fm.get("actions", {}))
        p = os.path.join(tmp, "act.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(fm, fh)
        try:
            m = Model.load(p); run_engines(m, ["actions"])
        except EXPECTED as e: pass
        except Exception as e: note("acciones", e)

    # 9) incidentes: casos corruptos y alertas corruptas; la correlación y el motor no deben romper
    if n % 3 == 2:
        fm = copy.deepcopy(full_model)
        fm["incidents"] = typed_swap(fm.get("incidents", {}))
        if n % 2 == 0:
            fm["detections"] = typed_swap(fm.get("detections", {}))
        p = os.path.join(tmp, "inc.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(fm, fh)
        try:
            m = Model.load(p); run_engines(m, ["incidents"])
        except EXPECTED as e: pass
        except Exception as e: note("incidentes", e)

    # 10) riesgo: política y fotos corruptas; el cálculo no debe romper
    if n % 3 == 0:
        fm = copy.deepcopy(full_model)
        fm["risk"] = typed_swap(fm.get("risk") or {"policy": {"cost_per_mwh": 5, "restore_hours": 4}, "snapshots": []})
        p = os.path.join(tmp, "risk.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(fm, fh)
        try:
            m = Model.load(p); run_engines(m, ["risk"])
        except EXPECTED as e: pass
        except Exception as e: note("riesgo", e)

# JSON anidado en exceso
deep = "[" * 100000 + "]" * 100000
p = os.path.join(tmp, "deep.json"); open(p, "w").write(deep)
for name, argv in (("model", ["validate", "-m", p]), ("functions", ["import", "functions", p, "-m", os.path.join(tmp, "o.json")])):
    try: main(argv)
    except Exception as e: note("deep-" + name, e)
for k, v in sorted(bad.items()): print(v, k)
print("iteraciones:", N, "| problemas distintos:", len(bad))
sys.exit(1 if bad else 0)
