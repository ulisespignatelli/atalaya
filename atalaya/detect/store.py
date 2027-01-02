"""Forma de los resultados de detección guardados en el modelo.

Un modelo viene de un archivo y un archivo puede traer cualquier cosa, así que el contenido se
valida y se normaliza al cargarlo, igual que el resto del modelo.
"""
SEVERITIES = ("high", "medium", "low", "info")
MAX_RULES = 500
MAX_ALERTS = 5000
MAX_TEXT = 300


class DetectionError(ValueError):
    pass


def _s(v, what, maxlen=MAX_TEXT, empty=True):
    if not isinstance(v, str) or (not v and not empty):
        raise DetectionError(f"detecciones mal formadas: '{what}' debe ser texto")
    return v[:maxlen]


def _n(v, what, integer=False):
    ok = isinstance(v, int) if integer else isinstance(v, (int, float))
    if isinstance(v, bool) or not ok or v != v or v in (float("inf"), float("-inf")):
        raise DetectionError(f"detecciones mal formadas: '{what}' debe ser un número finito")
    return v


def _strs(v, what, maxn=50):
    if not isinstance(v, list) or len(v) > maxn:
        raise DetectionError(f"detecciones mal formadas: '{what}' debe ser una lista corta")
    return [_s(x, what) for x in v]


def _scope(v):
    """Alcance de una regla (para la cobertura). Una regla vieja sin alcance queda como lista vacía."""
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > 20:
        raise DetectionError("detecciones mal formadas: 'scope' debe ser una lista corta")
    out = []
    for b in v:
        if not isinstance(b, dict) or b.get("event") not in ("request", "connect"):
            raise DetectionError("detecciones mal formadas: 'scope' inválido")
        item = {"event": b["event"], "protocols": [_s(x, "scope.protocols", 20) for x in _strs(b.get("protocols", []), "scope.protocols", 20)]}
        dst = b.get("dst")
        if dst is not None:
            if not isinstance(dst, dict):
                raise DetectionError("detecciones mal formadas: 'scope.dst' inválido")
            d = {}
            for k in ("assets", "not_assets", "zones", "not_zones"):
                if k in dst:
                    d[k] = [_s(x, "scope.dst", 80) for x in _strs(dst[k], "scope.dst", 100)]
            for k in ("public", "unknown"):
                if k in dst:
                    if not isinstance(dst[k], bool):
                        raise DetectionError("detecciones mal formadas: 'scope.dst' inválido")
                    d[k] = dst[k]
            item["dst"] = d
        out.append(item)
    return out


def empty():
    return {"rules": [], "alerts": [], "captures": [], "events": 0, "suppressed": {}}


def normalize(d):
    """Valida y normaliza un bloque de detecciones. Lanza DetectionError si no cierra."""
    if d in (None, {}):
        return empty()
    if not isinstance(d, dict):
        raise DetectionError("detecciones mal formadas: deben ser un objeto")
    rules, alerts = d.get("rules", []), d.get("alerts", [])
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise DetectionError("detecciones mal formadas: 'rules' debe ser una lista")
    if not isinstance(alerts, list) or len(alerts) > MAX_ALERTS:
        raise DetectionError(f"detecciones mal formadas: 'alerts' debe ser una lista de hasta {MAX_ALERTS}")
    out = empty()
    for r in rules:
        if not isinstance(r, dict) or r.get("severity") not in SEVERITIES:
            raise DetectionError("detecciones mal formadas: regla inválida")
        out["rules"].append({"id": _s(r.get("id"), "rule.id", 64, False), "title": _s(r.get("title"), "rule.title", 160),
                             "severity": r["severity"], "description": _s(r.get("description", ""), "rule.description"),
                             "refs": _strs(r.get("refs", []), "rule.refs"), "tags": _strs(r.get("tags", []), "rule.tags"),
                             "scope": _scope(r.get("scope"))})
    ids = {r["id"] for r in out["rules"]}
    for a in alerts:
        if not isinstance(a, dict) or a.get("severity") not in SEVERITIES:
            raise DetectionError("detecciones mal formadas: alerta inválida")
        rid = _s(a.get("rule"), "alert.rule", 64, False)
        if rid not in ids:
            raise DetectionError("detecciones mal formadas: una alerta cita una regla que no existe")
        port = a.get("port")
        out["alerts"].append({
            "rule": rid, "severity": a["severity"], "ts": _n(a.get("ts"), "alert.ts"),
            "last_ts": _n(a.get("last_ts"), "alert.last_ts"), "count": _n(a.get("count"), "alert.count", True),
            "src_ip": _s(a.get("src_ip"), "alert.src_ip", 64), "dst_ip": _s(a.get("dst_ip"), "alert.dst_ip", 64),
            "src": _s(a.get("src", ""), "alert.src", 100), "dst": _s(a.get("dst", ""), "alert.dst", 100),
            "protocol": _s(a.get("protocol", ""), "alert.protocol", 20),
            "port": _n(port, "alert.port", True) if port is not None else 0,
            "function": _s(a.get("function", ""), "alert.function", 60),
            "capture": _s(a.get("capture", ""), "alert.capture", 200)})
    out["captures"] = _strs(d.get("captures", []), "captures", 200)
    out["events"] = _n(d.get("events", 0), "events", True)
    sup = d.get("suppressed", {})
    if not isinstance(sup, dict) or len(sup) > MAX_RULES:
        raise DetectionError("detecciones mal formadas: 'suppressed' debe ser un objeto")
    out["suppressed"] = {_s(k, "suppressed", 64): _n(v, "suppressed", True) for k, v in sup.items()}
    return out
