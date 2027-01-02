"""Estado de la gestión de incidentes guardado en el modelo (`model.incidents`).

Los incidentes se calculan a partir de las alertas (no se guardan). Lo que se guarda es el *caso*: quién lo
tomó, en qué estado está, las notas y cómo se cerró, más la auditoría encadenada. Como el resto del modelo,
se valida al cargar; lo que no cierra es un IncidentError.
"""
import re

from ..access import store as _acc

ROLES = ("analyst", "lead")
STATUS = ("investigating", "contained", "closed")
RESOLUTIONS = ("true_positive", "false_positive", "accepted_risk")
MAX_CASES, MAX_NOTES, MAX_PEOPLE, MAX_EVENTS, MAX_TEXT = 5000, 100, 200, 20000, 500
_ID = re.compile(r"^INC-[0-9a-f]{8}$")


class IncidentError(ValueError):
    pass


def _bad(what):
    raise IncidentError(f"incidentes mal formados: {what}")


def _wrap(fn, *a):
    try:
        return fn(*a)
    except _acc.AccessError as exc:
        raise IncidentError(str(exc).replace("acceso remoto mal formado", "incidentes mal formados")) from None


def default_policy():
    return {"gap_minutes": 30, "close_high_needs_lead": True}


def empty():
    return {"policy": default_policy(), "people": [], "cases": [], "events": []}


def is_empty(x):
    return not (x["people"] or x["cases"] or x["events"])


def _policy(d):
    if d is None:
        return default_policy()
    if not isinstance(d, dict):
        _bad("'policy' debe ser un objeto")
    p = default_policy()
    if "gap_minutes" in d:
        p["gap_minutes"] = _wrap(_acc._n, d["gap_minutes"], "policy.gap_minutes", 1, 1440, True)
    if "close_high_needs_lead" in d:
        p["close_high_needs_lead"] = _wrap(_acc._bool, d["close_high_needs_lead"], "policy.close_high_needs_lead")
    return p


def _person(x):
    if not isinstance(x, dict):
        _bad("cada persona debe ser un objeto")
    roles = [_wrap(_acc._s, r, "roles", 20, False) for r in _wrap(_acc._list, x.get("roles", []), "roles", 5)]
    if any(r not in ROLES for r in roles):
        _bad("un rol no es válido (analyst o lead)")
    exp = x.get("expires")
    return {"id": _wrap(_acc._id, x.get("id"), "person.id"), "name": _wrap(_acc._s, x.get("name", ""), "person.name", 100),
            "org": _wrap(_acc._s, x.get("org", ""), "person.org", 100), "roles": sorted(set(roles)),
            "expires": None if exp is None else _wrap(_acc._n, exp, "person.expires")}


def _who_ts(x, what, with_text=True):
    if not isinstance(x, dict):
        _bad(f"'{what}' inválido")
    out = {"by": _wrap(_acc._id, x.get("by"), f"{what}.by"), "ts": _wrap(_acc._n, x.get("ts"), f"{what}.ts")}
    if with_text:
        out["text"] = _wrap(_acc._s, x.get("text", ""), f"{what}.text", MAX_TEXT)
    return out


def _case(x):
    if not isinstance(x, dict) or not isinstance(x.get("id"), str) or not _ID.match(x["id"]) or x.get("status") not in STATUS:
        _bad("caso inválido")
    closed = x.get("closed")
    if closed is not None:
        closed = _who_ts(closed, "closed")
        res = x["closed"].get("resolution")
        if res not in RESOLUTIONS:
            _bad("'closed.resolution' no es válida")
        closed["resolution"] = res
    if (x["status"] == "closed") != (closed is not None):
        _bad("un caso cerrado debe traer 'closed' y uno abierto no")
    assignee = x.get("assignee")
    return {"id": x["id"], "status": x["status"], "assignee": None if assignee is None else _wrap(_acc._id, assignee, "assignee"),
            "opened": _wrap(_acc._n, x.get("opened"), "opened"),
            "notes": [_who_ts(n, "note") for n in _wrap(_acc._list, x.get("notes", []), "notes", MAX_NOTES)], "closed": closed}


def _event(x):
    if not isinstance(x, dict):
        _bad("evento inválido")
    return _wrap(_acc._event, dict(x))


def normalize(d):
    """Valida y normaliza el estado. Lanza IncidentError si no cierra."""
    if d in (None, {}):
        return empty()
    if not isinstance(d, dict):
        _bad("debe ser un objeto")
    people = [_person(x) for x in _wrap(_acc._list, d.get("people", []), "people", MAX_PEOPLE)]
    cases = [_case(x) for x in _wrap(_acc._list, d.get("cases", []), "cases", MAX_CASES)]
    for items, what in ((people, "personas"), (cases, "casos")):
        if len({i["id"] for i in items}) != len(items):
            _bad(f"hay {what} con el mismo id")
    events = [_event(x) for x in _wrap(_acc._list, d.get("events", []), "events", MAX_EVENTS)]
    return {"policy": _policy(d.get("policy")), "people": people, "cases": cases, "events": events}
