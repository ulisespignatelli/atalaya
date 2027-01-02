"""Motor de consecuencias: de la red de datos a la red eléctrica.

Responde una pregunta que los otros motores no pueden: si alguien toma el control de este
equipo (o de todo lo que alcanza desde él), ¿qué pasa con el suministro?

Cómo funciona:
1. El modelo declara una red eléctrica (`process.grid`) y qué elementos opera cada activo
   (`process.bindings`: un PLC abre el interruptor de la línea L1, una RTU corta una carga, etc.).
2. Para cada activo se simula la pérdida de control: se abren sus elementos y se resuelve el
   flujo de potencia (pandapower). Se compara con el caso base.
3. Desde cada punto de entrada no confiable (IT o terceros, equipo fuera de inventario, IP pública,
   sin zona) se calcula todo lo que alcanza por flujos, conductos y zonas, y se simula tomar
   todo a la vez. Es el peor caso: supone movimiento lateral sin fricción.

pandapower es opcional. Sin él, el motor avisa cómo instalarlo y el resto de Atalaya funciona igual.
"""
import copy
import logging
import warnings
from collections import defaultdict, deque

from .. import grid
from ..model import is_public
from . import Engine, Finding, FindingList, flow_key, register

REF_RISK = "IEC 62443-3-2 (evaluación de riesgos y consecuencias)"
REF_SP800 = "NIST SP 800-82 Rev. 3 (guía de seguridad OT)"
OBSERVED_PREFIXES = ("captura:", "otscope:")
DEFAULT_LIMITS = {"vm_min": 0.95, "vm_max": 1.05, "loading_max": 100.0}
DEFAULT_ASSUMPTIONS = {"max_hops": 3, "same_zone": True, "conduits": True}
HIGH_PCT, MEDIUM_PCT = 20.0, 5.0


def _label(net, table, idx):
    name = net[table].at[idx, "name"] if "name" in net[table].columns else None
    return f"{table}:{name}" if isinstance(name, str) and name else f"{table}:{idx}"


class _Sim:
    """Simula pérdidas de control sobre una red de pandapower."""

    def __init__(self, net, limits):
        import pandapower as pp
        self.pp = pp
        self.net, self.limits = net, limits
        logging.getLogger("pandapower").setLevel(logging.ERROR)
        self._cache = {}
        base = self._solve(net)
        if base is None:
            raise grid.ProcessError("el flujo de potencia del caso base no converge: revisá la red")
        self.base_mw = base["served_mw"]
        self.base_overloads = set(base["overloads"])
        self.base_violations = set(base["violations"])
        self.base = base

    def _solve(self, net):
        pp = self.pp
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                pp.runpp(net, numba=False)
            except (FloatingPointError, ZeroDivisionError):
                return None  # red degenerada (p. ej. impedancia nula): se trata como "no converge"
            except Exception as exc:  # noqa: BLE001 (pandapower lanza varios tipos)
                if exc.__class__.__name__ in ("LoadflowNotConverged", "AlgorithmUnknown"):
                    return None
                raise
        lim = self.limits
        served = float(net.res_load["p_mw"].fillna(0).sum()) if len(net.load) else 0.0
        overloads, violations = [], []
        for table in ("line", "trafo"):
            res = net[f"res_{table}"]["loading_percent"]
            for idx, v in res.items():
                if v == v and v > lim["loading_max"]:
                    overloads.append(_label(net, table, idx))
        for idx, v in net.res_bus["vm_pu"].items():
            if v == v and not (lim["vm_min"] <= v <= lim["vm_max"]):
                name = net.bus.at[idx, "name"]
                violations.append(name if isinstance(name, str) and name else f"bus:{idx}")
        return {"served_mw": served, "overloads": overloads, "violations": violations}

    def trip(self, refs):
        """Abre los elementos `refs` (tipo:nombre) y devuelve las consecuencias frente al caso base."""
        key = frozenset(refs)
        if key in self._cache:
            return self._cache[key]
        net = copy.deepcopy(self.net)
        for ref in refs:
            kind, idx = grid.resolve(net, ref)
            net[kind].at[idx, "in_service"] = False
        res = self._solve(net)
        total = self.base_mw
        if res is None:
            out = {"unserved_mw": round(total, 2), "unserved_pct": 100.0, "collapsed": True,
                   "new_overloads": [], "voltage_violations": []}
        else:
            lost = max(total - res["served_mw"], 0.0)
            out = {"unserved_mw": round(lost, 2),
                   "unserved_pct": round(100.0 * lost / total, 1) if total else 0.0,
                   "collapsed": False,
                   "new_overloads": sorted(set(res["overloads"]) - self.base_overloads),
                   "voltage_violations": sorted(set(res["violations"]) - self.base_violations)}
        out["severity"] = _severity(out)
        self._cache[key] = out
        return out


def _severity(m):
    if m["collapsed"] or m["unserved_pct"] >= HIGH_PCT:
        return "high"
    if m["unserved_pct"] >= MEDIUM_PCT or m["new_overloads"] or m["voltage_violations"]:
        return "medium"
    if m["unserved_mw"] > 0:
        return "low"
    return None


def _declared(a):
    return any(not s.startswith(OBSERVED_PREFIXES) for s in a.get("sources", []))


def _entry_reason(model, aid, has_decl, explicit):
    a = model.assets[aid]
    zid = model.zone_of(aid)
    rank = model.zone_rank(zid) if zid else None
    if aid in explicit:
        return "punto de entrada indicado"
    if a.get("ip") and is_public(a["ip"]):
        return "IP pública"
    if has_decl and not _declared(a):
        return "no figura en el inventario"
    if rank is not None and rank >= 4:
        return "IT o terceros"
    if not zid:
        return "sin zona"
    return None


def _edges(model, assumptions):
    edges = defaultdict(list)
    for f in model.flows.values():
        edges[f["src"]].append((f["dst"], "flujo", flow_key(f)))
    by_zone = defaultdict(list)
    for aid, a in model.assets.items():
        if a.get("zone"):
            by_zone[a["zone"]].append(aid)
    if assumptions["same_zone"]:
        for members in by_zone.values():
            for a in members:
                edges[a].extend((b, "misma zona", None) for b in members if b != a)
    if assumptions["conduits"]:
        for c in model.conduits:
            for a in by_zone.get(c["from"], []):
                edges[a].extend((b, f"conducto {c['id']}", None) for b in by_zone.get(c["to"], []))
    return edges


def _reach(edges, start, max_hops):
    """BFS: {activo: (padre, tipo de arista, clave de flujo)} hasta `max_hops` saltos."""
    seen = {start: None}
    queue = deque([(start, 0)])
    while queue:
        node, depth = queue.popleft()
        if depth == max_hops:
            continue
        for nxt, kind, fkey in edges.get(node, []):
            if nxt not in seen:
                seen[nxt] = (node, kind, fkey)
                queue.append((nxt, depth + 1))
    return seen


def _path(seen, target):
    steps, node = [], target
    while seen[node] is not None:
        parent, kind, fkey = seen[node]
        steps.append((node, kind, fkey))
        node = parent
    steps.reverse()
    return node, steps


def _path_text(start, steps):
    return " → ".join([start] + [f"{n} ({k})" for n, k, _ in steps])


def _describe(m):
    if m["collapsed"]:
        return "el flujo de potencia no converge: colapso del sistema"
    parts = [f"{m['unserved_mw']:g} MW sin servicio ({m['unserved_pct']:g}% de la carga)"]
    if m["new_overloads"]:
        parts.append("sobrecarga en " + ", ".join(m["new_overloads"][:4]))
    if m["voltage_violations"]:
        parts.append("tensión fuera de rango en " + ", ".join(m["voltage_violations"][:4]))
    return "; ".join(parts)


@register
class Consequence(Engine):
    name = "consequence"
    title = "Consecuencias físicas: de la red de datos a la red eléctrica"

    def run(self, model):
        out = FindingList()
        proc = model.process
        if not proc:
            return out
        problems = grid.check_process(proc, set(model.assets))
        if problems:
            out.append(Finding("conseq:config", "medium", "El proceso físico está mal definido",
                               "No se evaluaron consecuencias: " + "; ".join(problems[:4]) + ".",
                               refs=[REF_RISK]))
            return out
        if not grid.available():
            out.append(Finding(
                "conseq:no-pandapower", "info", "Falta pandapower para evaluar consecuencias",
                "El modelo define un proceso físico, pero pandapower no está instalado. "
                "Instalalo con: pip install \"atalaya[consequence]\".", refs=[REF_RISK]))
            return out
        try:
            return self._evaluate(model, proc, out)
        except grid.ProcessError as exc:
            out.append(Finding("conseq:config", "medium", "No se pudieron evaluar las consecuencias",
                               str(exc), refs=[REF_RISK]))
            return out

    def _evaluate(self, model, proc, out):
        limits = dict(DEFAULT_LIMITS, **(proc.get("limits") or {}))
        assumptions = dict(DEFAULT_ASSUMPTIONS, **(proc.get("assumptions") or {}))
        net = grid.build_grid(proc["grid"])
        bindings = defaultdict(list)
        for b in proc.get("bindings", []):
            for ref in b["trips"]:
                grid.resolve(net, ref)               # falla ahora si el elemento no existe
                if ref not in bindings[b["asset"]]:
                    bindings[b["asset"]].append(ref)
        sim = _Sim(net, limits)

        scenarios = []
        direct = {}
        for aid in sorted(bindings):
            m = sim.trip(bindings[aid])
            direct[aid] = m
            scenarios.append(dict(m, id=f"direct:{aid}", kind="direct", label=aid,
                                  assets=[aid], trips=list(bindings[aid])))

        has_decl = any(_declared(a) for a in model.assets.values())
        explicit = set(proc.get("entries", []))
        edges = _edges(model, assumptions)
        for aid in sorted(model.assets):
            reason = _entry_reason(model, aid, has_decl, explicit)
            if not reason:
                continue
            seen = _reach(edges, aid, assumptions["max_hops"])
            reached = sorted(a for a in seen if a in bindings)
            if not reached:
                continue
            trips = sorted({t for a in reached for t in bindings[a]})
            m = sim.trip(trips)
            worst = max(reached, key=lambda a: (direct[a]["unserved_mw"], a))
            scenarios.append(dict(m, id=f"entry:{aid}", kind="entry", label=aid, reason=reason,
                                  assets=reached, trips=trips))
            if not m["severity"]:
                continue
            start, steps = _path(seen, worst) if worst != aid else (aid, [])
            fkeys = [fk for _, _, fk in steps if fk]
            out.append(Finding(
                f"conseq:entry:{aid}", m["severity"],
                "Un equipo expuesto alcanza elementos con consecuencia física",
                f"{aid} ({reason}) alcanza {len(reached)} equipo(s) que operan la red eléctrica: "
                f"{', '.join(reached[:6])}{'…' if len(reached) > 6 else ''}. Si los controla a la vez: "
                f"{_describe(m)}. Camino más corto hasta {worst}: {_path_text(start, steps)}.",
                assets=[aid] + reached, flows=fkeys, refs=[REF_RISK, REF_SP800]))

        scenarios.sort(key=lambda s: (s["kind"] != "entry", -s["unserved_mw"], s["id"]))
        out.extra = {
            "kind": "consequence", "grid": net.name or proc["grid"].get("name", ""),
            "base_mw": round(sim.base_mw, 2), "limits": limits, "assumptions": assumptions,
            "base_overloads": sorted(sim.base_overloads),
            "base_violations": sorted(sim.base_violations), "scenarios": scenarios}
        return out
