"""Forma de los resultados de proceso físico guardados en el modelo (se valida al cargar)."""
import math

SEVERITIES = ("high", "medium", "low", "info")
MAX_INVARIANTS = 1000
MAX_ALERTS = 5000
MAX_TEXT = 300


class PhysicsError(ValueError):
    pass


def _bad(what):
    raise PhysicsError(f"proceso físico mal formado: '{what}'")


def _s(v, what, maxlen=MAX_TEXT, empty=True):
    if not isinstance(v, str) or (not v and not empty):
        _bad(what)
    return v[:maxlen]


def _n(v, what, integer=False, none=False):
    if v is None and none:
        return None
    ok = isinstance(v, int) if integer else isinstance(v, (int, float))
    if isinstance(v, bool) or not ok or not math.isfinite(v):
        _bad(what)
    return v


def _strs(v, what, maxn=50):
    if not isinstance(v, list) or len(v) > maxn:
        _bad(what)
    return [_s(x, what, 64) for x in v]


def empty():
    return {"invariants": [], "alerts": [], "files": [], "rows": 0, "suppressed": {}, "evaluation": None}


def normalize(d):
    if d is None:
        return empty()
    if not isinstance(d, dict):
        _bad("physical")
    invs = d.get("invariants", [])
    alerts = d.get("alerts", [])
    if not isinstance(invs, list) or len(invs) > MAX_INVARIANTS or not isinstance(alerts, list) or len(alerts) > MAX_ALERTS:
        _bad("invariants/alerts")
    out_i, ids = [], set()
    for r in invs:
        if not isinstance(r, dict):
            _bad("invariante")
        sev = r.get("severity")
        if sev not in SEVERITIES:
            _bad("severity")
        i = {"id": _s(r.get("id"), "id", 64, False), "title": _s(r.get("title"), "title", empty=False),
             "severity": sev, "asset": _s(r.get("asset", ""), "asset", 64),
             "description": _s(r.get("description", ""), "description"),
             "type": _s(r.get("type"), "type", 20, False), "signals": _strs(r.get("signals", []), "signals"),
             "refs": _strs(r.get("refs", []), "refs")}
        ids.add(i["id"])
        out_i.append(i)
    out_a = []
    for a in alerts:
        if not isinstance(a, dict) or a.get("invariant") not in ids or a.get("severity") not in SEVERITIES:
            _bad("alerta")
        out_a.append({"invariant": a["invariant"], "severity": a["severity"],
                      "asset": _s(a.get("asset", ""), "asset", 64),
                      "start": _n(a.get("start"), "start"), "end": _n(a.get("end"), "end"),
                      "samples": _n(a.get("samples"), "samples", True), "peak": _n(a.get("peak"), "peak"),
                      "signals": _strs(a.get("signals", []), "signals"), "source": _s(a.get("source", ""), "source", 120)})
    sup = d.get("suppressed", {})
    if not isinstance(sup, dict) or len(sup) > MAX_INVARIANTS:
        _bad("suppressed")
    ev = d.get("evaluation")
    if ev is not None:
        if not isinstance(ev, dict):
            _bad("evaluation")
        segs = ev.get("segments", [])
        if not isinstance(segs, list) or len(segs) > 200:
            _bad("segments")
        ev = {"label": _s(ev.get("label", ""), "label", 64), "attacks": _n(ev.get("attacks"), "attacks", True),
              "detected": _n(ev.get("detected"), "detected", True),
              "mean_ttd_s": _n(ev.get("mean_ttd_s"), "mean_ttd_s", none=True),
              "episodes": _n(ev.get("episodes"), "episodes", True),
              "false_episodes": _n(ev.get("false_episodes"), "false_episodes", True),
              "precision": _n(ev.get("precision"), "precision", none=True),
              "recall": _n(ev.get("recall"), "recall", none=True),
              "segments": [{"source": _s(g.get("source", ""), "source", 120), "start": _n(g.get("start"), "start"),
                            "end": _n(g.get("end"), "end"), "detected": bool(g.get("detected")),
                            "ttd_s": _n(g.get("ttd_s"), "ttd_s", none=True), "by": _strs(g.get("by", []), "by", 10)}
                           for g in segs if isinstance(g, dict)]}
    return {"invariants": out_i, "alerts": out_a, "files": _strs(d.get("files", []), "files", 100),
            "rows": _n(d.get("rows", 0), "rows", True),
            "suppressed": {_s(k, "suppressed", 64): _n(v, "suppressed", True) for k, v in sup.items()},
            "evaluation": ev}
