"""Gestión del caso de un incidente: tomarlo, anotar, cambiar el estado, cerrarlo y reabrirlo.

Todas las funciones reciben la hora (`now`). Cada paso deja un evento en la auditoría encadenada (la misma del
broker y de las acciones). Quien actúa se declara, no se autentica, hasta la etapa 10.
"""
from ..access import audit
from ..access.store import AccessError
from . import correlate
from .store import RESOLUTIONS, IncidentError, normalize

MIN_TEXT = 8


def _audit(x, ts, actor, action, iid="", detail=""):
    try:
        return audit.append(x, ts, actor, action, iid, "", detail)
    except AccessError as exc:
        raise IncidentError(str(exc)) from None


def _person(x, who, now, what, lead=False):
    p = next((p for p in x["people"] if p["id"] == who), None)
    if p is None or not p["roles"]:
        raise IncidentError(f"{str(who)[:40]} no puede {what}: no figura como analista")
    if lead and "lead" not in p["roles"]:
        raise IncidentError(f"{who[:40]} no puede {what}: hace falta el rol de responsable (lead)")
    if p["expires"] is not None and now > p["expires"]:
        raise IncidentError(f"la cuenta de {who[:40]} está vencida: no puede {what}")
    return p


def _known(model, iid):
    for c in correlate.cluster(model):
        if c["id"] == iid:
            return c
    raise IncidentError(f"no existe el incidente {str(iid)[:40]} (los incidentes salen de las alertas: corré 'incidents list')")


def _case(x, iid):
    return next((c for c in x["cases"] if c["id"] == iid), None)


def _text(text, what):
    text = str(text).strip()
    if len(text) < MIN_TEXT or len(text) > 500:
        raise IncidentError(f"{what}: entre {MIN_TEXT} y 500 caracteres")
    return text


def import_config(model, cfg, now, actor="cli"):
    """Carga personas y política (`atalaya.incidents/1`). No toca los casos ni la auditoría."""
    if not isinstance(cfg, dict) or cfg.get("schema") != "atalaya.incidents/1":
        raise IncidentError("configuración no soportada: se esperaba el esquema atalaya.incidents/1")
    x = model.incidents
    new = normalize({"policy": cfg.get("policy"), "people": cfg.get("people", []), "cases": x["cases"], "events": x["events"]})
    x["policy"], x["people"] = new["policy"], new["people"]
    _audit(x, now, actor, "config_imported", detail=f"{len(x['people'])} persona(s)")
    return len(x["people"])


def take(model, iid, by, now, assignee=None):
    x = model.incidents
    _known(model, iid)
    _person(x, by, now, "tomar el incidente")
    who = assignee or by
    if who != by:
        _person(x, who, now, "recibir el incidente")
    case = _case(x, iid)
    if case is None:
        case = {"id": iid, "status": "investigating", "assignee": who, "opened": float(now), "notes": [], "closed": None}
        x["cases"].append(case)
    elif case["status"] == "closed":
        raise IncidentError(f"el incidente {iid} está cerrado: reabrilo antes de tomarlo")
    else:
        case["assignee"] = who
    _audit(x, now, by, "taken", iid, f"asignado a {who}")
    return case


def _open_case(model, iid, by, now, what):
    x = model.incidents
    _known(model, iid)
    _person(x, by, now, what)
    case = _case(x, iid)
    if case is None:
        raise IncidentError(f"el incidente {iid} todavía no lo tomó nadie: usá 'incidents take'")
    return x, case


def note(model, iid, by, text, now):
    x, case = _open_case(model, iid, by, now, "anotar")
    text = _text(text, "la nota")
    if len(case["notes"]) >= 100:
        raise IncidentError("el caso llegó al tope de 100 notas")
    case["notes"].append({"by": by, "ts": float(now), "text": text})
    _audit(x, now, by, "noted", iid, text[:200])
    return case


def set_status(model, iid, by, status, now):
    if status not in ("investigating", "contained"):
        raise IncidentError("el estado debe ser investigating o contained (para cerrar usá 'incidents close')")
    x, case = _open_case(model, iid, by, now, "cambiar el estado")
    if case["status"] == "closed":
        raise IncidentError(f"el incidente {iid} está cerrado: reabrilo antes")
    case["status"] = status
    _audit(x, now, by, "status", iid, status)
    return case


def close(model, iid, by, resolution, text, now):
    x, case = _open_case(model, iid, by, now, "cerrar")
    if case["status"] == "closed":
        raise IncidentError(f"el incidente {iid} ya está cerrado")
    if resolution not in RESOLUTIONS:
        raise IncidentError(f"la resolución debe ser una de: {', '.join(RESOLUTIONS)}")
    text = _text(text, "el motivo del cierre")
    sev = correlate.severity_of(_known(model, iid)["alerts"])
    if sev == "high" and x["policy"]["close_high_needs_lead"]:
        _person(x, by, now, "cerrar un incidente de severidad alta", lead=True)
    case["status"] = "closed"
    case["closed"] = {"by": by, "ts": float(now), "text": text, "resolution": resolution}
    _audit(x, now, by, "closed", iid, f"{resolution}: {text[:160]}")
    return case


def reopen(model, iid, by, reason, now):
    x, case = _open_case(model, iid, by, now, "reabrir")
    if case["status"] != "closed":
        raise IncidentError(f"el incidente {iid} no está cerrado")
    reason = _text(reason, "el motivo de la reapertura")
    case["status"], case["closed"] = "investigating", None
    case["notes"].append({"by": by, "ts": float(now), "text": "Reabierto: " + reason})
    _audit(x, now, by, "reopened", iid, reason[:200])
    return case
