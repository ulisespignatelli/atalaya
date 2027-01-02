"""Forma del estado del marco de acciones guardado en el modelo (`model.actions`).

Como el resto del modelo, viene de un archivo y se valida al cargarlo. Lo que no cierra es un ActionError.
"""
import re

from ..access import store as _acc

TYPES = ("isolate", "block_flow", "revoke_access")
LEVELS = ("observe", "recommend", "approve", "automatic")  # de menos a más autonomía
STATUS = ("recommended", "pending", "approved", "rejected", "expired", "executed", "rolled_back", "done_manual")
RISKS = ("low", "medium", "high", "unknown")
MODES = ("lab",)  # "production" no existe hasta la etapa 10 (usuarios, MFA, auditoría con control de acceso)
MAX_ACTIONS, MAX_EVENTS, MAX_PEOPLE, MAX_TEXT, MAX_CUT = 5000, 20000, 500, 300, 500
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class ActionError(ValueError):
    pass


def _bad(what):
    raise ActionError(f"acciones mal formadas: {what}")


def _wrap(fn, *a, **k):
    try:
        return fn(*a, **k)
    except _acc.AccessError as exc:
        raise ActionError(str(exc).replace("acceso remoto mal formado", "acciones mal formadas")) from None


def _s(v, what, maxlen=MAX_TEXT):
    return _wrap(_acc._s, v, what, maxlen)


def _n(v, what, lo=0.0, hi=_acc.MAX_TS, integer=False):
    return _wrap(_acc._n, v, what, lo, hi, integer)


def _bool(v, what):
    return _wrap(_acc._bool, v, what)


def _list(v, what, maxn):
    return _wrap(_acc._list, v, what, maxn)


def _strs(v, what, maxn, maxlen=120):
    return [_s(x, what, maxlen) for x in _list(v, what, maxn)]


def default_policy():
    return {"mode": "lab", "autonomy": {"default": "recommend", "zones": {}}, "min_approvals": 1,
            "critical_approvals": 2, "critical_zones": [], "expire_minutes": 60, "max_per_hour": 3, "frozen": False}


def empty():
    return {"policy": default_policy(), "people": [], "actions": [], "events": []}


def is_empty(a):
    return not (a["people"] or a["actions"] or a["events"])


def _level(v, what):
    if v not in LEVELS:
        _bad(f"'{what}' debe ser uno de: {', '.join(LEVELS)}")
    return v


def _policy(d):
    if d is None:
        return default_policy()
    if not isinstance(d, dict):
        _bad("'policy' debe ser un objeto")
    p = default_policy()
    if "mode" in d:
        if d["mode"] not in MODES:
            _bad("'policy.mode' solo admite 'lab': el modo producción no existe hasta la etapa 10")
        p["mode"] = d["mode"]
    if "autonomy" in d:
        a = d["autonomy"]
        if not isinstance(a, dict):
            _bad("'policy.autonomy' debe ser un objeto")
        zones = a.get("zones", {})
        if not isinstance(zones, dict) or len(zones) > 200:
            _bad("'policy.autonomy.zones' debe ser un objeto de hasta 200 zonas")
        p["autonomy"] = {"default": _level(a.get("default", "recommend"), "policy.autonomy.default"),
                         "zones": {_s(k, "zona", 80): _level(v, "policy.autonomy.zones") for k, v in zones.items()}}
    if "min_approvals" in d:
        p["min_approvals"] = _n(d["min_approvals"], "policy.min_approvals", 1, 5, True)
    if "critical_approvals" in d:
        p["critical_approvals"] = _n(d["critical_approvals"], "policy.critical_approvals", 1, 5, True)
    if p["critical_approvals"] < p["min_approvals"]:
        _bad("'policy.critical_approvals' no puede ser menor que 'min_approvals'")
    if "critical_zones" in d:
        p["critical_zones"] = _strs(d["critical_zones"], "policy.critical_zones", 50, 80)
    if "expire_minutes" in d:
        p["expire_minutes"] = _n(d["expire_minutes"], "policy.expire_minutes", 1, 10080, True)
    if "max_per_hour" in d:
        p["max_per_hour"] = _n(d["max_per_hour"], "policy.max_per_hour", 1, 100, True)
    if "frozen" in d:
        p["frozen"] = _bool(d["frozen"], "policy.frozen")
    return p


def _params(t, x):
    if not isinstance(x, dict):
        _bad("'params' debe ser un objeto")
    if t == "isolate":
        return {"zones": _strs(x.get("zones", []), "params.zones", 50, 80), "assets": _strs(x.get("assets", []), "params.assets", 200),
                "outside": _bool(x.get("outside", False), "params.outside")}
    if t == "block_flow":
        return {"flow": _s(x.get("flow"), "params.flow", 200)}
    return {"request": _s(x.get("request"), "params.request", 64)}


def _sim(x):
    if not isinstance(x, dict) or x.get("risk") not in RISKS:
        _bad("simulación inválida")
    return {"lost": _strs(x.get("lost", []), "sim.lost", 500), "degraded": _strs(x.get("degraded", []), "sim.degraded", 500),
            "cut_flows": _strs(x.get("cut_flows", []), "sim.cut_flows", MAX_CUT, 200), "risk": x["risk"],
            "measured": _bool(x.get("measured", False), "sim.measured")}


def _who_ts(x, what, extra=()):
    if x is None:
        return None
    if not isinstance(x, dict):
        _bad(f"'{what}' inválido")
    out = {"by": _wrap(_acc._id, x.get("by"), f"{what}.by"),
           "ts": _n(x.get("ts"), f"{what}.ts")}
    for k in extra:
        out[k] = _s(x.get(k, ""), f"{what}.{k}")
    return out


def _action(x):
    if not isinstance(x, dict) or x.get("type") not in TYPES or x.get("status") not in STATUS:
        _bad("acción inválida")
    if not isinstance(x.get("id"), str) or not _ID.match(x["id"]):
        _bad("'id' de la acción inválido")
    appr = []
    for a in _list(x.get("approvals", []), "approvals", 10):
        appr.append(_who_ts(a, "approval"))
    ex = x.get("executed")
    executed = None if ex is None else dict(_who_ts(ex, "executed"), mode=_s(ex.get("mode", "lab"), "executed.mode", 20),
                                           change=_strs(ex.get("change", []), "executed.change", MAX_CUT, 200))
    return {"id": x["id"], "type": x["type"], "params": _params(x["type"], x.get("params", {})),
            "title": _s(x.get("title", ""), "title", 200), "reason": _s(x.get("reason", ""), "reason"),
            "proposer": _wrap(_acc._id, x.get("proposer"), "proposer"), "created": _n(x.get("created"), "created"),
            "expires": _n(x.get("expires"), "expires"), "status": x["status"],
            "level": _level(x.get("level"), "level"), "critical": _bool(x.get("critical", False), "critical"),
            "zones": _strs(x.get("zones", []), "zones", 100, 80), "sim": _sim(x.get("sim")),
            "required": _n(x.get("required", 1), "required", 1, 5, True), "approvals": appr,
            "rejection": _who_ts(x.get("rejection"), "rejection", ("reason",)), "executed": executed,
            "rolled_back": _who_ts(x.get("rolled_back"), "rolled_back", ("reason",)),
            "note": _s(x.get("note", ""), "note")}


def _event(x):
    if not isinstance(x, dict):
        _bad("evento inválido")
    ev = _wrap(_acc._event, dict(x))
    return ev


def _unique(items, what):
    seen = set()
    for i in items:
        if i["id"] in seen:
            _bad(f"hay {what} con el mismo id: {i['id'][:40]}")
        seen.add(i["id"])
    return items


def normalize(d):
    """Valida y normaliza el estado. Lanza ActionError si no cierra."""
    if d in (None, {}):
        return empty()
    if not isinstance(d, dict):
        _bad("debe ser un objeto")
    people = _unique([_wrap(_acc._person, x) for x in _list(d.get("people", []), "people", MAX_PEOPLE)], "personas")
    actions = _unique([_action(x) for x in _list(d.get("actions", []), "actions", MAX_ACTIONS)], "acciones")
    events = [_event(x) for x in _list(d.get("events", []), "events", MAX_EVENTS)]
    return {"policy": _policy(d.get("policy")), "people": people, "actions": actions, "events": events}
