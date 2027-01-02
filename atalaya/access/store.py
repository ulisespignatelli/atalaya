"""Forma del estado del broker de acceso remoto guardado en el modelo (`model.remote_access`).

Un modelo viene de un archivo y un archivo puede traer cualquier cosa, así que el bloque se valida y se
normaliza al cargarlo, igual que el resto del modelo. Lo que no cierra es un AccessError.
"""
import re

KINDS = ("internal", "third_party")
ROLES = ("requester", "approver")
REQUEST_STATUS = ("pending", "approved", "denied", "expired", "revoked", "completed")
SESSION_STATUS = ("active", "closed", "revoked")
DEFAULT_METHODS = ("ssh", "rdp", "vnc", "https", "vpn")
MAX_PEOPLE, MAX_REQUESTS, MAX_SESSIONS, MAX_EVENTS = 500, 5000, 5000, 20000
MAX_TEXT = 300
MAX_TS = 4102444800.0  # año 2100
_ID = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")


class AccessError(ValueError):
    pass


def _bad(what):
    raise AccessError(f"acceso remoto mal formado: {what}")


def _s(v, what, maxlen=MAX_TEXT, empty=True):
    if not isinstance(v, str) or (not v and not empty):
        _bad(f"'{what}' debe ser texto")
    return v[:maxlen]


def _id(v, what):
    if not isinstance(v, str) or not _ID.match(v):
        _bad(f"'{what}' debe ser un identificador corto (letras, números, . _ - @)")
    return v


def _n(v, what, lo=0.0, hi=MAX_TS, integer=False):
    ok = isinstance(v, int) if integer else isinstance(v, (int, float))
    if isinstance(v, bool) or not ok or v != v or not lo <= v <= hi:
        _bad(f"'{what}' debe ser un número entre {lo:g} y {hi:g}")
    return v


def _bool(v, what):
    if not isinstance(v, bool):
        _bad(f"'{what}' debe ser verdadero o falso")
    return v


def _list(v, what, maxn):
    if not isinstance(v, list) or len(v) > maxn:
        _bad(f"'{what}' debe ser una lista de hasta {maxn}")
    return v


def default_policy():
    return {"max_minutes": 240, "min_approvals": 1, "critical_approvals": 2, "critical_zones": [],
            "broker_zone": "", "methods": list(DEFAULT_METHODS), "grace_minutes": 10,
            "require_work_order_third_party": True}


def empty():
    return {"policy": default_policy(), "people": [], "requests": [], "sessions": [], "events": []}


def is_empty(ra):
    return not (ra["people"] or ra["requests"] or ra["sessions"] or ra["events"])


def _policy(d):
    if d is None:
        return default_policy()
    if not isinstance(d, dict):
        _bad("'policy' debe ser un objeto")
    p = default_policy()
    if "max_minutes" in d:
        p["max_minutes"] = _n(d["max_minutes"], "policy.max_minutes", 1, 10080, True)
    if "min_approvals" in d:
        p["min_approvals"] = _n(d["min_approvals"], "policy.min_approvals", 1, 5, True)
    if "critical_approvals" in d:
        p["critical_approvals"] = _n(d["critical_approvals"], "policy.critical_approvals", 1, 5, True)
    if p["critical_approvals"] < p["min_approvals"]:
        _bad("'policy.critical_approvals' no puede ser menor que 'min_approvals'")
    if "critical_zones" in d:
        p["critical_zones"] = [_s(x, "policy.critical_zones", 80) for x in _list(d["critical_zones"], "policy.critical_zones", 50)]
    if "broker_zone" in d:
        p["broker_zone"] = _s(d["broker_zone"], "policy.broker_zone", 80)
    if "methods" in d:
        m = [_s(x, "policy.methods", 20, False).lower() for x in _list(d["methods"], "policy.methods", 10)]
        if not m:
            _bad("'policy.methods' no puede estar vacío")
        p["methods"] = m
    if "grace_minutes" in d:
        p["grace_minutes"] = _n(d["grace_minutes"], "policy.grace_minutes", 0, 120, True)
    if "require_work_order_third_party" in d:
        p["require_work_order_third_party"] = _bool(d["require_work_order_third_party"], "policy.require_work_order_third_party")
    return p


def _person(x):
    if not isinstance(x, dict):
        _bad("cada persona debe ser un objeto")
    kind = x.get("kind", "internal")
    if kind not in KINDS:
        _bad("'kind' de una persona debe ser internal o third_party")
    roles = [_s(r, "roles", 20, False) for r in _list(x.get("roles", []), "roles", 5)]
    if any(r not in ROLES for r in roles):
        _bad("un rol no es válido (requester o approver)")
    exp = x.get("expires")
    return {"id": _id(x.get("id"), "person.id"), "name": _s(x.get("name", ""), "person.name", 100),
            "org": _s(x.get("org", ""), "person.org", 100), "kind": kind, "roles": sorted(set(roles)),
            "expires": None if exp is None else _n(exp, "person.expires")}


def _cred(c):
    if c is None:
        return None
    if not isinstance(c, dict) or not isinstance(c.get("hash"), str) or not _HEX.match(c["hash"]):
        _bad("credencial inválida")
    return {"hash": c["hash"], "expires": _n(c.get("expires"), "cred.expires"),
            "used": _bool(c.get("used", False), "cred.used"),
            "failures": _n(c.get("failures", 0), "cred.failures", 0, 1000, True)}


def _request(x):
    if not isinstance(x, dict) or x.get("status") not in REQUEST_STATUS:
        _bad("solicitud inválida")
    appr = []
    for a in _list(x.get("approvals", []), "approvals", 10):
        if not isinstance(a, dict):
            _bad("aprobación inválida")
        appr.append({"by": _id(a.get("by"), "approval.by"), "ts": _n(a.get("ts"), "approval.ts")})
    den = x.get("denial")
    if den is not None:
        if not isinstance(den, dict):
            _bad("rechazo inválido")
        den = {"by": _id(den.get("by"), "denial.by"), "ts": _n(den.get("ts"), "denial.ts"),
               "reason": _s(den.get("reason", ""), "denial.reason")}
    return {"id": _id(x.get("id"), "request.id"), "requester": _id(x.get("requester"), "request.requester"),
            "target": _s(x.get("target"), "request.target", 100, False), "method": _s(x.get("method"), "request.method", 20, False).lower(),
            "reason": _s(x.get("reason", ""), "request.reason"), "work_order": _s(x.get("work_order", ""), "request.work_order", 60),
            "created": _n(x.get("created"), "request.created"), "start": _n(x.get("start"), "request.start"),
            "end": _n(x.get("end"), "request.end"), "status": x["status"],
            "required": _n(x.get("required", 1), "request.required", 1, 5, True),
            "approvals": appr, "denial": den, "cred": _cred(x.get("cred"))}


def _session(x):
    if not isinstance(x, dict) or x.get("status") not in SESSION_STATUS:
        _bad("sesión inválida")
    end = x.get("end")
    rec = x.get("recording_sha256", "")
    if not isinstance(rec, str) or (rec and not _HEX.match(rec)):
        _bad("'recording_sha256' debe ser un hash SHA-256 en hexadecimal")
    cmds = x.get("commands")
    return {"id": _id(x.get("id"), "session.id"), "request": _id(x.get("request"), "session.request"),
            "start": _n(x.get("start"), "session.start"), "end": None if end is None else _n(end, "session.end"),
            "status": x["status"], "source_ip": _s(x.get("source_ip", ""), "session.source_ip", 64),
            "commands": None if cmds is None else _n(cmds, "session.commands", 0, 10**9, True),
            "recording_sha256": rec}


def _event(x):
    if not isinstance(x, dict):
        _bad("evento inválido")
    for k in ("prev", "hash"):
        if not isinstance(x.get(k), str) or not _HEX.match(x[k]):
            _bad(f"'{k}' de un evento debe ser un hash SHA-256 en hexadecimal")
    return {"seq": _n(x.get("seq"), "event.seq", 1, 10**9, True), "ts": _n(x.get("ts"), "event.ts"),
            "actor": _s(x.get("actor", ""), "event.actor", 80), "action": _s(x.get("action"), "event.action", 40, False),
            "request": _s(x.get("request", ""), "event.request", 64), "session": _s(x.get("session", ""), "event.session", 64),
            "detail": _s(x.get("detail", ""), "event.detail"), "prev": x["prev"], "hash": x["hash"]}


def _unique(items, what):
    seen = set()
    for i in items:
        if i["id"] in seen:
            _bad(f"hay dos {what} con el mismo id: {i['id'][:40]}")
        seen.add(i["id"])
    return items


def normalize(d):
    """Valida y normaliza el estado del broker. Lanza AccessError si no cierra."""
    if d in (None, {}):
        return empty()
    if not isinstance(d, dict):
        _bad("debe ser un objeto")
    people = _unique([_person(x) for x in _list(d.get("people", []), "people", MAX_PEOPLE)], "personas")
    requests = _unique([_request(x) for x in _list(d.get("requests", []), "requests", MAX_REQUESTS)], "solicitudes")
    sessions = _unique([_session(x) for x in _list(d.get("sessions", []), "sessions", MAX_SESSIONS)], "sesiones")
    events = [_event(x) for x in _list(d.get("events", []), "events", MAX_EVENTS)]
    return {"policy": _policy(d.get("policy")), "people": people, "requests": requests,
            "sessions": sessions, "events": events}
