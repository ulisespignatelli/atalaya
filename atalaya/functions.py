"""Funciones de la planta: qué hace falta para que cada una opere y en qué orden se recupera.

Una *función* es algo que la planta tiene que seguir haciendo (bombear, dosificar, telecontrolar
la subestación). Declara de qué depende:

* `requires.assets`: equipos que tienen que estar encendidos.
* `requires.flows`: comunicaciones (`origen>destino:puerto`) que tienen que estar intactas.
* `manual_fallback`: si se puede seguir operando a mano o en local cuando falla la parte remota.
* `depends_on`: otras funciones que tienen que estar de pie primero.
* `rto_minutes` y `recovery_minutes`: tiempo objetivo y tiempo que lleva recuperarla.

Este módulo solo calcula: no ejecuta nada ni toca la red. Todo lo que lee viene de archivos y se
valida antes de usarse.
"""
from collections import deque

from .model import ModelError

CRITICALITIES = ("high", "medium", "low")
OK, DEGRADED, LOST = "ok", "degradada", "perdida"
_RANK = {OK: 0, DEGRADED: 1, LOST: 2}
MAX_FUNCTIONS = 5000
MAX_TEXT = 500
MAX_MINUTES = 10 ** 6


def _is_text(v, limit=MAX_TEXT):
    return isinstance(v, str) and len(v) <= limit


def _text_list(v):
    return isinstance(v, list) and all(_is_text(x, 200) and x for x in v) and len(v) <= 1000


def _minutes(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= MAX_MINUTES


def check_record(raw):
    """Valida la forma de una función (sin mirar el resto del modelo). Lista de problemas."""
    if not isinstance(raw, dict):
        return ["cada función debe ser un objeto"]
    fid = raw.get("id")
    if not _is_text(fid, 64) or not fid:
        return ["toda función necesita un 'id' de texto (hasta 64 caracteres)"]
    p = []
    w = f"función {fid}"
    for key in ("name", "fallback_note"):
        if key in raw and not _is_text(raw[key]):
            p.append(f"{w}: '{key}' debe ser texto de hasta {MAX_TEXT} caracteres")
    if raw.get("criticality", "medium") not in CRITICALITIES:
        p.append(f"{w}: 'criticality' debe ser {', '.join(CRITICALITIES)}")
    if "manual_fallback" in raw and not isinstance(raw["manual_fallback"], bool):
        p.append(f"{w}: 'manual_fallback' debe ser true o false")
    req = raw.get("requires", {})
    if not isinstance(req, dict):
        p.append(f"{w}: 'requires' debe ser un objeto")
    else:
        for k in ("assets", "flows"):
            if k in req and not _text_list(req[k]):
                p.append(f"{w}: 'requires.{k}' debe ser una lista de textos")
    if "depends_on" in raw and not _text_list(raw["depends_on"]):
        p.append(f"{w}: 'depends_on' debe ser una lista de textos")
    for key in ("rto_minutes", "recovery_minutes"):
        if raw.get(key) is not None and not _minutes(raw[key]):
            p.append(f"{w}: '{key}' debe ser un número de minutos entre 0 y {MAX_MINUTES}")
    return p


def normalize(raw):
    """Devuelve la función con todos los campos. Hay que validarla antes con `check_record`."""
    req = raw.get("requires") or {}
    return {
        "id": raw["id"], "name": raw.get("name") or raw["id"],
        "criticality": raw.get("criticality", "medium"),
        "requires": {"assets": list(req.get("assets", [])), "flows": list(req.get("flows", []))},
        "manual_fallback": bool(raw.get("manual_fallback", False)),
        "fallback_note": raw.get("fallback_note", ""),
        "depends_on": list(raw.get("depends_on", [])),
        "rto_minutes": raw.get("rto_minutes"),
        "recovery_minutes": raw.get("recovery_minutes") or 0,
    }


def load_records(raw_list):
    """Valida y normaliza una lista de funciones. Lanza ModelError si la forma es inválida."""
    if not isinstance(raw_list, list):
        raise ModelError("las funciones deben ser una lista")
    if len(raw_list) > MAX_FUNCTIONS:
        raise ModelError(f"demasiadas funciones (máximo {MAX_FUNCTIONS})")
    problems = []
    for raw in raw_list:
        problems += check_record(raw)
    ids = [r.get("id") for r in raw_list if isinstance(r, dict) and isinstance(r.get("id"), str)]
    problems += [f"función duplicada: {i}" for i in sorted({i for i in ids if ids.count(i) > 1})]
    if problems:
        raise ModelError("funciones inválidas: " + "; ".join(problems[:5]))
    return [normalize(r) for r in raw_list]


def check_functions(funcs, asset_ids, flow_keys):
    """Valida las referencias de las funciones contra el modelo, y que no haya ciclos."""
    problems = []
    for fid, f in funcs.items():
        for a in f["requires"]["assets"]:
            if a not in asset_ids:
                problems.append(f"la función {fid} requiere un activo inexistente: {a}")
        for k in f["requires"]["flows"]:
            if k not in flow_keys:
                problems.append(f"la función {fid} requiere un flujo inexistente: {k}")
        for d in f["depends_on"]:
            if d not in funcs:
                problems.append(f"la función {fid} depende de una función inexistente: {d}")
            elif d == fid:
                problems.append(f"la función {fid} depende de sí misma")
    order = recovery(funcs)
    if order["cycle"]:
        problems.append("dependencias circulares entre funciones: " + ", ".join(order["cycle"]))
    return problems


# ---------------------------------------------------------------------------------------
class Scenario:
    """Una acción de contención: aislar zonas o equipos de la red, o apagar equipos."""

    def __init__(self, label, isolate_assets=(), shutdown=(), zones=()):
        self.label = label
        self.zones = tuple(zones)
        self.isolate_assets = frozenset(isolate_assets)
        self.shutdown = frozenset(shutdown)

    def isolated(self, model):
        """Activos que quedan en el grupo aislado (zonas pedidas + equipos pedidos)."""
        group = set(self.isolate_assets)
        zones = set(self.zones)
        for aid, a in model.assets.items():
            if a.get("zone") in zones:
                group.add(aid)
        return group

    def cut_flows(self, model):
        """Claves de los flujos que se cortan: los que cruzan el límite del grupo aislado
        y los que tocan un equipo apagado. Los flujos dentro del grupo siguen."""
        from .engines import flow_key
        group = self.isolated(model)
        cut = set()
        for f in model.flows.values():
            a, b = f["src"], f["dst"]
            crosses = (a in group) != (b in group)
            if crosses or a in self.shutdown or b in self.shutdown:
                cut.add(flow_key(f))
        return cut


def evaluate(model, scenario):
    """Estado de cada función bajo el escenario: {id: {"status", "reasons"}}."""
    cut = scenario.cut_flows(model)
    funcs = model.functions
    result = {}
    for fid, f in funcs.items():
        reasons = [f"{a} apagado" for a in f["requires"]["assets"] if a in scenario.shutdown]
        reasons += [f"flujo {k} cortado" for k in f["requires"]["flows"] if k in cut]
        status = OK if not reasons else (DEGRADED if f["manual_fallback"] else LOST)
        result[fid] = {"status": status, "reasons": reasons}
    # Propagación: una dependencia caída arrastra a quien depende de ella. Solo sube de
    # estado y hay un máximo de dos escalones por función, así que termina siempre.
    for _ in range(2 * len(funcs) + 1):
        changed = False
        for fid, f in funcs.items():
            current = _RANK[result[fid]["status"]]
            for d in f["depends_on"]:
                if d not in result:
                    continue
                dep = _RANK[result[d]["status"]]
                if dep == 0:
                    continue
                contribution = 1 if (dep == 2 and f["manual_fallback"]) else dep
                if contribution > current:
                    current = contribution
                    status = DEGRADED if contribution == 1 else LOST
                    result[fid] = {"status": status, "reasons": result[fid]["reasons"]
                                   + [f"depende de {funcs[d]['name']} ({result[d]['status']})"]}
                    changed = True
        if not changed:
            break
    return result


def recovery(funcs):
    """Orden de recuperación y ruta crítica.

    Cada función se recupera después de sus dependencias. Las que no dependen entre sí pueden
    recuperarse en paralelo (se supone que hay gente para hacerlo). `finish` es el minuto en el
    que queda de pie: su propio tiempo más el de la dependencia que más tarda.
    """
    indeg = {fid: 0 for fid in funcs}
    users = {fid: [] for fid in funcs}
    for fid, f in funcs.items():
        for d in f["depends_on"]:
            if d in funcs and d != fid:
                indeg[fid] += 1
                users[d].append(fid)
    queue = deque(sorted(fid for fid, n in indeg.items() if n == 0))
    order, finish, prev = [], {}, {}
    while queue:
        fid = queue.popleft()
        order.append(fid)
        deps = [d for d in funcs[fid]["depends_on"] if d in finish]
        slowest = max(deps, key=lambda d: (finish[d], d)) if deps else None
        finish[fid] = funcs[fid]["recovery_minutes"] + (finish[slowest] if slowest else 0)
        prev[fid] = slowest
        for u in sorted(users[fid]):
            indeg[u] -= 1
            if indeg[u] == 0:
                queue.append(u)
    stuck = sorted(fid for fid in funcs if fid not in finish)
    chains = {}
    for fid in order:
        chain, node = [], fid
        while node:
            chain.append(node)
            node = prev[node]
        chains[fid] = list(reversed(chain))
    return {"order": order, "finish": finish, "chains": chains, "cycle": stuck}
