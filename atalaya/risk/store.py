"""Estado del índice de riesgo guardado en el modelo (`model.risk`): política y fotos para la tendencia.

El índice se calcula siempre a partir del resto del modelo; lo único que se guarda es la política (pesos, costo
por MWh, horas de restablecimiento) y las *fotos* periódicas del índice, que sirven para ver la tendencia. Las fotos
no están encadenadas: sirven para ver la evolución, no como prueba. Se valida al cargar (RiskError si no cierra).
"""
import math
import re

COMPONENTS = ("exposure", "consequence", "coverage", "posture", "alerts")
DEFAULT_WEIGHTS = {"exposure": 0.25, "consequence": 0.25, "coverage": 0.15, "posture": 0.15, "alerts": 0.20}
MAX_SNAPSHOTS, MAX_LABEL = 1000, 80
_ID = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_ZONE = re.compile(r"^.{1,80}$")


class RiskError(ValueError):
    pass


def _bad(what):
    raise RiskError(f"riesgo mal formado: {what}")


def _num(v, what, lo=0.0, hi=1e12):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        _bad(f"'{what}' debe ser un número entre {lo:g} y {hi:g}")
    return float(v)


def default_policy():
    return {"weights": dict(DEFAULT_WEIGHTS), "cost_per_mwh": 0.0, "currency": "", "restore_hours": 8.0}


def empty():
    return {"policy": default_policy(), "snapshots": []}


def is_empty(x):
    return not x["snapshots"] and x["policy"] == default_policy()


def _policy(d):
    p = default_policy()
    if d is None:
        return p
    if not isinstance(d, dict):
        _bad("'policy' debe ser un objeto")
    if "weights" in d:
        w = d["weights"]
        if not isinstance(w, dict) or set(w) != set(COMPONENTS):
            _bad("'policy.weights' debe tener exactamente: " + ", ".join(COMPONENTS))
        vals = {k: _num(v, f"weights.{k}", 0.0, 1.0) for k, v in w.items()}
        if abs(sum(vals.values()) - 1.0) > 0.001:
            _bad("los pesos deben sumar 1")
        p["weights"] = vals
    if "cost_per_mwh" in d:
        p["cost_per_mwh"] = _num(d["cost_per_mwh"], "policy.cost_per_mwh", 0.0, 1e9)
    if "currency" in d:
        c = d["currency"]
        if not isinstance(c, str) or len(c) > 8 or not re.match(r"^[A-Za-z$€£ ]*$", c):
            _bad("'policy.currency' debe ser un texto corto (por ejemplo USD)")
        p["currency"] = c.strip()
    if "restore_hours" in d:
        p["restore_hours"] = _num(d["restore_hours"], "policy.restore_hours", 0.1, 8760.0)
    return p


def _snapshot(x):
    if not isinstance(x, dict):
        _bad("foto inválida")
    comps, zones = x.get("components"), x.get("zones", {})
    if not isinstance(comps, dict) or set(comps) != set(COMPONENTS) or not isinstance(zones, dict) or len(zones) > 500:
        _bad("foto con componentes o zonas inválidos")
    label, by = x.get("label", ""), x.get("by", "")
    if not isinstance(label, str) or len(label) > MAX_LABEL or not isinstance(by, str) or (by and not _ID.match(by)):
        _bad("foto con etiqueta o autor inválidos")
    cost = x.get("cost")
    for z in zones:
        if not isinstance(z, str) or not _ZONE.match(z):
            _bad("nombre de zona inválido en una foto")
    return {"ts": _num(x.get("ts"), "snapshot.ts"), "index": _num(x.get("index"), "snapshot.index", 0.0, 100.0),
            "components": {k: _num(v, f"snapshot.components.{k}", 0.0, 100.0) for k, v in comps.items()},
            "zones": {z: _num(v, "snapshot.zones", 0.0, 100.0) for z, v in zones.items()},
            "cost": None if cost is None else _num(cost, "snapshot.cost", 0.0, 1e15), "label": label, "by": by}


def normalize(d):
    if d in (None, {}):
        return empty()
    if not isinstance(d, dict):
        _bad("debe ser un objeto")
    snaps = d.get("snapshots", [])
    if not isinstance(snaps, list) or len(snaps) > MAX_SNAPSHOTS:
        _bad(f"'snapshots' debe ser una lista de hasta {MAX_SNAPSHOTS}")
    snaps = [_snapshot(s) for s in snaps]
    if any(a["ts"] > b["ts"] for a, b in zip(snaps, snaps[1:])):
        _bad("las fotos deben estar en orden de tiempo")
    return {"policy": _policy(d.get("policy")), "snapshots": snaps}
