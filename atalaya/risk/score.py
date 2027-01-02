"""Cálculo del índice de riesgo OT (0 a 100, más alto es peor) y su explicación.

Cinco componentes, cada uno de 0 a 100, combinados con pesos de la política:
  exposición   hallazgos de segmentación y desvío (saturación 1 - e^(-puntos/40))
  consecuencia daño posible, en % de carga sin servicio, alcanzable desde equipos expuestos (simulado)
  cobertura    100 menos el % de técnicas esperadas que tienen detector
  postura      hallazgos del acceso remoto, de las acciones y de la gestión de incidentes
  alertas      incidentes abiertos y desvíos físicos activos
Puntos por hallazgo: alta 10, media 4, baja 1. Eslabón más débil: el índice nunca baja de 0,7 por el
componente más alto, para que un punto crítico no se diluya entre componentes buenos.
El índice es una herramienta para priorizar y comparar en el tiempo, no una medida absoluta ni una probabilidad.
"""
import math

from .store import COMPONENTS

POINTS = {"high": 10, "medium": 4, "low": 1, "info": 0}
K = {"exposure": 40.0, "posture": 30.0, "alerts": 25.0, "zone": 40.0}
WEAKEST_LINK = 0.7
LEVELS = ((25, "low", "Bajo"), (50, "moderate", "Moderado"), (75, "high", "Alto"), (101, "critical", "Crítico"))
NAMES = {"exposure": "Exposición", "consequence": "Consecuencia posible", "coverage": "Cobertura de detección",
         "posture": "Postura y gobierno", "alerts": "Alertas abiertas"}
MAX_DRIVERS, MAX_PLAN, MAX_ASSETS = 5, 8, 10
SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
STATE_WEIGHT = {"new": 1.5, "reopened": 1.5, "investigating": 1.0, "contained": 0.5}


def level_of(index):
    for top, key, es in LEVELS:
        if index < top:
            return key, es
    return "critical", "Crítico"


def _sat(points, k):
    return 100.0 * (1.0 - math.exp(-max(points, 0.0) / k))


def _items(prior, engines):
    """Hallazgos de los motores pedidos como (motor, hallazgo)."""
    return [(e, f) for e in engines for f in (prior.get(e) or [])]


def _finding_points(items, skip=()):
    return sum(POINTS.get(f.severity, 0) for _e, f in items if f.id not in skip)


def _drivers(items, limit=MAX_DRIVERS):
    ranked = sorted(items, key=lambda ef: (-POINTS.get(ef[1].severity, 0), ef[1].id))
    return [{"id": f.id, "engine": e, "severity": f.severity, "title": f.title, "points": POINTS.get(f.severity, 0)}
            for e, f in ranked[:limit] if POINTS.get(f.severity, 0) > 0]


def _consequence(prior, skip=()):
    extra = getattr(prior.get("consequence"), "extra", None) or {}
    sc = extra.get("scenarios") or []
    sc = [s for s in sc if f"conseq:{s.get('id')}" not in skip]
    entry = [s for s in sc if s.get("kind") == "entry"]
    direct = [s for s in sc if s.get("kind") != "entry"]
    pool, factor = (entry, 1.0) if entry else (direct, 0.5)
    if not pool:
        return 0.0, None, []
    worst = max(pool, key=lambda s: (100.0 if s.get("collapsed") else s.get("unserved_pct", 0.0), s.get("unserved_mw", 0.0)))
    value = min(100.0, (100.0 if worst.get("collapsed") else worst.get("unserved_pct", 0.0)) * factor)
    drv = [{"id": f"conseq:{s['id']}", "engine": "consequence", "severity": s.get("severity", "info"),
            "title": f"{s.get('label', '')}: {s.get('unserved_mw', 0):g} MW ({s.get('unserved_pct', 0):g} %) sin servicio",
            "points": round(s.get("unserved_pct", 0.0), 1)}
           for s in sorted(pool, key=lambda s: -s.get("unserved_pct", 0.0))[:MAX_DRIVERS]]
    return value, worst, drv


def _alert_items(prior):
    inc = getattr(prior.get("incidents"), "extra", None) or {}
    rows = [r for r in inc.get("incidents", []) if r.get("state") != "closed"]
    pts = sum(POINTS.get(r["severity"], 0) * STATE_WEIGHT.get(r["state"], 1.0) for r in rows)
    return rows, pts


def components(model, prior, skip=()):
    """Devuelve {componente: (valor, puntos_de_hallazgos, impulsores)} y datos auxiliares."""
    out = {}
    ex = _items(prior, ("segmentation", "drift"))
    out["exposure"] = (_sat(_finding_points(ex, skip), K["exposure"]), ex)
    po = [(e, f) for e, f in _items(prior, ("access", "actions", "incidents")) if not f.id.startswith("inc:INC-") and not f.id.startswith("inc:reopened:")]
    out["posture"] = (_sat(_finding_points(po, skip), K["posture"]), po)
    rows, ipts = _alert_items(prior)
    ph = _items(prior, ("physics",))
    if any(f"inc:{r['id']}" in skip for r in rows):
        ipts = sum(POINTS.get(r["severity"], 0) * STATE_WEIGHT.get(r["state"], 1.0) for r in rows if f"inc:{r['id']}" not in skip)
    al = [("incidents", f) for f in (prior.get("incidents") or []) if f.id.startswith("inc:INC-") and f.id not in skip] + ph
    out["alerts"] = (_sat(ipts + _finding_points(ph, skip), K["alerts"]), al)
    return out


def compute(model, prior, policy, skip=()):
    comp = components(model, prior, skip)
    cons_value, worst, cons_drv = _consequence(prior, skip)
    cov = getattr(prior.get("coverage"), "extra", None) or {}
    pct = (cov.get("summary") or {}).get("pct")
    cov_value = 0.0 if pct is None else max(0.0, min(100.0, 100.0 - float(pct)))
    values = {"exposure": comp["exposure"][0], "consequence": cons_value, "coverage": cov_value,
              "posture": comp["posture"][0], "alerts": comp["alerts"][0]}
    drivers = {"exposure": _drivers(comp["exposure"][1]), "consequence": cons_drv,
               "coverage": [{"id": f.id, "engine": "coverage", "severity": f.severity, "title": f.title, "points": POINTS.get(f.severity, 0)}
                            for f in (prior.get("coverage") or [])[:MAX_DRIVERS]],
               "posture": _drivers(comp["posture"][1]), "alerts": _drivers(comp["alerts"][1])}
    w = policy["weights"]
    raw = sum(w[c] * values[c] for c in COMPONENTS)
    index = max(raw, WEAKEST_LINK * max(values.values()))
    return {"index": index, "raw": raw, "values": values, "drivers": drivers, "worst": worst, "pct_covered": pct}


def _zones(model, prior):
    zone_of = {a["id"]: a.get("zone") or "sin zona" for a in model.assets.values()}
    pts = {}
    for f in (f for fs in prior.values() for f in fs):
        p = POINTS.get(f.severity, 0)
        if not p:
            continue
        for z in {zone_of.get(a, "sin zona") for a in f.assets if a in zone_of}:
            pts[z] = pts.get(z, 0) + p
    return {z: round(_sat(p, K["zone"]), 1) for z, p in sorted(pts.items())}


def _assets(model, prior):
    pts, info = {}, {}
    for e, fs in prior.items():
        for f in fs:
            p = POINTS.get(f.severity, 0)
            for a in set(f.assets):
                if a in model.assets and p:
                    pts[a] = pts.get(a, 0) + p
    cov = getattr(prior.get("coverage"), "extra", None) or {}
    for x in cov.get("assets", []):
        info[x["id"]] = x.get("impact_mw")
    top = sorted(pts, key=lambda a: (-pts[a], a))[:MAX_ASSETS]
    return [{"id": a, "zone": model.assets[a].get("zone") or "sin zona", "type": model.assets[a].get("type", ""),
             "points": pts[a], "impact_mw": info.get(a)} for a in top]


def _trend(snaps, index):
    prev = snaps[-1] if snaps else None
    return {"previous": None if prev is None else round(prev["index"], 1),
            "delta": None if prev is None else round(index - prev["index"], 1),
            "series": [{"ts": s["ts"], "index": round(s["index"], 1), "label": s["label"]} for s in snaps[-60:]]}


def _plan(model, prior, policy, base):
    """Plan de reducción: resolver los mayores impulsores, en orden, y cuánto quedaría el índice después de cada paso.

    Es acumulativo a propósito: cuando dos caminos llevan al mismo daño, resolver uno solo no baja nada y el plan lo muestra.
    """
    cands = {}
    for c in ("consequence", "alerts", "exposure", "posture"):
        for d in base["drivers"][c]:
            cands.setdefault(d["id"], d)
    order = sorted(cands.values(), key=lambda d: (SEV_RANK.get(d["severity"], 9), -d["points"], d["id"]))[:MAX_PLAN]
    out, skip, cur = [], set(), base["index"]
    for d in order:
        skip.add(d["id"])
        after = compute(model, prior, policy, skip=skip)["index"]
        out.append({"id": d["id"], "engine": d["engine"], "title": d["title"], "severity": d["severity"],
                    "gain": round(cur - after, 1), "index_after": round(after, 1)})
        cur = after
    return out


def cost_of(base, policy):
    """Pérdida posible por una interrupción simulada del peor caso alcanzable. Sin costo por MWh en la política, no hay cifra."""
    w = base["worst"]
    if not w or not policy["cost_per_mwh"]:
        return None
    mw, hours = float(w.get("unserved_mw", 0.0)), policy["restore_hours"]
    return {"mw": round(mw, 2), "hours": hours, "per_mwh": policy["cost_per_mwh"], "currency": policy["currency"],
            "amount": round(mw * hours * policy["cost_per_mwh"], 2), "scenario": str(w.get("label", ""))[:80]}


def build(model, prior):
    policy = model.risk["policy"]
    base = compute(model, prior, policy)
    idx = round(base["index"], 1)
    key, es = level_of(base["index"])
    comps = [{"id": c, "name": NAMES[c], "value": round(base["values"][c], 1), "weight": policy["weights"][c],
              "points": round(policy["weights"][c] * base["values"][c], 1), "drivers": base["drivers"][c]} for c in COMPONENTS]
    weakest = max(COMPONENTS, key=lambda c: base["values"][c])
    return {"index": idx, "level": key, "level_es": es, "raw": round(base["raw"], 1),
            "weakest_link": {"component": weakest, "name": NAMES[weakest], "floor": round(WEAKEST_LINK * base["values"][weakest], 1),
                             "applies": base["index"] > base["raw"] + 1e-9},
            "components": comps, "zones": _zones(model, prior), "assets": _assets(model, prior),
            "plan": _plan(model, prior, policy, base), "cost": cost_of(base, policy),
            "trend": _trend(model.risk["snapshots"], base["index"]), "policy": policy,
            "open_incidents": len(_alert_items(prior)[0])}
