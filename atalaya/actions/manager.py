"""Ciclo de vida de una acción: proponer, aprobar, ejecutar, revertir. Todo deja rastro en la auditoría.

Principios (ver docs/ACCIONES.md):
- Se mide el costo antes de actuar y se vuelve a medir al ejecutar: si empeoró desde que aprobaron, no se ejecuta.
- El nivel de autonomía se define por zona (observar, recomendar, aprobar y ejecutar, automático) y gana el más
  restrictivo de las zonas que toca la acción. Lo automático solo corre si el riesgo es bajo y no es crítica.
- Quien propone no aprueba su propia acción. Las críticas piden más de una aprobación de personas distintas.
- Hay tope de ejecuciones por hora y un interruptor general (`freeze`).
- En esta etapa solo existe el modo laboratorio: registra el cambio que se haría y no toca ningún equipo.
  Los ejecutores reales (firewalls, switches) llegan en la 7c y no se usan en producción antes de la etapa 10.
- Quien actúa se declara, no se autentica (igual que en el broker de acceso remoto) hasta la etapa 10.
"""
import re

from ..access import audit
from ..access import broker as access_broker
from ..access.store import AccessError
from . import simulate as sim
from .store import LEVELS, MAX_ACTIONS, ActionError, normalize

MIN_REASON = 8
_NUM = re.compile(r"(\d+)$")


def _a(model):
    return model.actions


def _audit(a, ts, actor, action, aid="", detail=""):
    try:
        return audit.append(a, ts, actor, action, aid, "", detail)
    except AccessError as exc:
        raise ActionError(str(exc)) from None


def _person(a, pid):
    return next((p for p in a["people"] if p["id"] == pid), None)


def _live(p, now, what):
    if p["expires"] is not None and now > p["expires"]:
        raise ActionError(f"la cuenta de {p['id']} está vencida: no puede {what}")


def _internal(a, who, now, what, role=None):
    p = _person(a, who)
    if p is None or p["kind"] != "internal" or (role and role not in p["roles"]):
        need = {"approver": "un aprobador interno", "requester": "una persona interna con rol de solicitante"}.get(role, "una persona interna")
        raise ActionError(f"{who[:40]} no puede {what}: no es {need}")
    _live(p, now, what)
    return p


def _get(a, aid):
    for x in a["actions"]:
        if x["id"] == aid:
            return x
    raise ActionError(f"no existe la acción {str(aid)[:40]}")


def _next_id(a):
    n = max([int(m.group(1)) for x in a["actions"] if (m := _NUM.search(x["id"]))] + [0])
    return f"AC-{n + 1:04d}"


def import_config(model, cfg, now, actor="cli"):
    """Carga personas y política (`atalaya.actions/1`). No toca las acciones ni la auditoría."""
    if not isinstance(cfg, dict) or cfg.get("schema") != "atalaya.actions/1":
        raise ActionError("configuración no soportada: se esperaba el esquema atalaya.actions/1")
    a = _a(model)
    new = normalize({"policy": cfg.get("policy"), "people": cfg.get("people", []), "actions": a["actions"], "events": a["events"]})
    a["policy"], a["people"] = new["policy"], new["people"]
    _audit(a, now, actor, "config_imported", detail=f"{len(a['people'])} persona(s)")
    return len(a["people"])


def level_for(policy, zones):
    """Nivel efectivo: el más restrictivo entre las zonas que toca la acción."""
    auto = policy["autonomy"]
    levels = [auto["zones"].get(z, auto["default"]) for z in zones] or [auto["default"]]
    return min(levels, key=LEVELS.index)


def _title(typ, params):
    if typ == "isolate":
        parts = (["IT, terceros y exterior"] if params["outside"] else []) + [f"zona {z}" for z in params["zones"]] + [f"equipo {x}" for x in params["assets"]]
        return "Aislar " + ", ".join(parts)
    if typ == "block_flow":
        return f"Bloquear el flujo {params['flow']}"
    return f"Revocar el acceso {params['request']}"


def propose(model, proposer, typ, params, reason, now):
    a = _a(model)
    pol = a["policy"]
    if len(a["actions"]) >= MAX_ACTIONS:
        raise ActionError("se llegó al tope de acciones: archivá las viejas antes de seguir")
    _internal(a, proposer, now, "proponer acciones", "requester")
    if typ not in ("isolate", "block_flow", "revoke_access"):
        raise ActionError(f"tipo de acción desconocido: {str(typ)[:30]}")
    reason = str(reason).strip()
    if not MIN_REASON <= len(reason) <= 300:
        raise ActionError(f"el motivo debe tener entre {MIN_REASON} y 300 caracteres")
    params = normalize_params(typ, params)
    result = sim.simulate(model, typ, params)
    zones = sim.zones_of(model, typ, params)
    level = level_for(pol, zones)
    if level == "observe":
        raise ActionError("las zonas que toca esta acción están en modo observar: no se admiten propuestas")
    critical = result["risk"] in ("high", "unknown") or any(z in pol["critical_zones"] for z in zones)
    act = {"id": _next_id(a), "type": typ, "params": params, "title": _title(typ, params), "reason": reason,
           "proposer": proposer, "created": float(now), "expires": float(now) + pol["expire_minutes"] * 60,
           "status": "recommended" if level == "recommend" else "pending", "level": level, "critical": critical,
           "zones": zones, "sim": result, "required": pol["critical_approvals"] if critical else pol["min_approvals"],
           "approvals": [], "rejection": None, "executed": None, "rolled_back": None, "note": ""}
    a["actions"].append(act)
    _audit(a, now, proposer, "proposed", act["id"], f"{act['title']} | riesgo {result['risk']} | nivel {level}")
    if level == "automatic" and not critical and result["risk"] == "low":
        try:
            execute(model, act["id"], "auto", now, automatic=True)
        except ActionError as exc:
            _audit(a, now, "auto", "auto_blocked", act["id"], str(exc)[:200])
    return act


def normalize_params(typ, params):
    from .store import _params
    return _params(typ, params if isinstance(params, dict) else {})


def approve(model, aid, approver, now):
    a = _a(model)
    act = _get(a, aid)
    _internal(a, approver, now, "aprobar", "approver")
    _check_open(a, act, now, ("pending",))
    if approver == act["proposer"]:
        raise ActionError("quien propone una acción no puede aprobarla")
    if any(x["by"] == approver for x in act["approvals"]):
        raise ActionError(f"{approver[:40]} ya aprobó esta acción: hacen falta personas distintas")
    act["approvals"].append({"by": approver, "ts": float(now)})
    _audit(a, now, approver, "approved", aid, f"{len(act['approvals'])} de {act['required']}")
    if len(act["approvals"]) >= act["required"]:
        act["status"] = "approved"
    return act


def _check_open(a, act, now, allowed):
    if act["status"] not in allowed:
        raise ActionError(f"la acción {act['id']} está en estado {act['status']}: no admite este paso")
    if now > act["expires"]:
        act["status"] = "expired"
        _audit(a, now, "sistema", "expired", act["id"], "venció sin resolverse")
        raise ActionError(f"la acción {act['id']} venció: proponela de nuevo")


def reject(model, aid, by, reason, now):
    a = _a(model)
    act = _get(a, aid)
    _internal(a, by, now, "rechazar", "approver")
    _check_open(a, act, now, ("pending", "approved"))
    act["status"], act["rejection"] = "rejected", {"by": by, "ts": float(now), "reason": str(reason)[:300]}
    _audit(a, now, by, "rejected", aid, str(reason)[:200])
    return act


def mark_done(model, aid, by, note, now):
    """Para el nivel 'recomendar': una persona hizo el cambio a mano y lo deja registrado."""
    a = _a(model)
    act = _get(a, aid)
    _internal(a, by, now, "registrar el cambio")
    if act["status"] != "recommended":
        raise ActionError("solo se registran a mano las acciones que quedaron como recomendación")
    act["status"], act["note"] = "done_manual", str(note)[:300]
    _audit(a, now, by, "done_manual", aid, str(note)[:200])
    return act


def _rate_ok(a, now):
    recent = [x for x in a["actions"] if x["executed"] and now - x["executed"]["ts"] < 3600 and x["executed"]["ts"] <= now]
    return len(recent) < a["policy"]["max_per_hour"]


def execute(model, aid, actor, now, automatic=False):
    a = _a(model)
    pol = a["policy"]
    act = _get(a, aid)
    if not automatic:
        _internal(a, actor, now, "ejecutar acciones")
    if pol["frozen"]:
        raise ActionError("el interruptor general está activado: no se ejecuta nada hasta levantarlo")
    if pol["mode"] != "lab":
        raise ActionError("solo existe el modo laboratorio hasta la etapa 10")
    if automatic:
        if act["status"] != "pending" or act["critical"] or act["sim"]["risk"] != "low" or act["level"] != "automatic":
            raise ActionError("no cumple las condiciones para ejecutarse sola")
    else:
        _check_open(a, act, now, ("approved",))
    if not _rate_ok(a, now):
        raise ActionError(f"se llegó al tope de {pol['max_per_hour']} ejecución(es) por hora")
    now_sim = sim.simulate(model, act["type"], act["params"])
    if sim.worse(now_sim, act["sim"]):
        act["status"] = "expired"
        _audit(a, now, actor, "stale_simulation", aid, f"riesgo {act['sim']['risk']} → {now_sim['risk']}")
        raise ActionError("el costo de la acción empeoró desde que se simuló: proponela de nuevo para que se apruebe con lo actual")
    if act["type"] == "revoke_access":
        try:
            access_broker.revoke_checked(model, act["params"]["request"], actor, f"acción {aid}: {act['reason']}", now)
        except AccessError as exc:
            raise ActionError(str(exc)) from None
        change = [act["params"]["request"]]
    else:
        change = list(now_sim["cut_flows"])
    act["status"] = "executed"
    act["executed"] = {"by": actor, "ts": float(now), "mode": pol["mode"], "change": change[:500]}
    _audit(a, now, actor, "executed", aid, f"modo {pol['mode']}, {len(change)} cambio(s)")
    return act


def rollback(model, aid, by, reason, now):
    a = _a(model)
    act = _get(a, aid)
    _internal(a, by, now, "revertir", "approver")
    if act["status"] != "executed":
        raise ActionError("solo se revierte una acción ejecutada")
    if act["type"] == "revoke_access":
        raise ActionError("revocar un acceso no se revierte: hay que pedir uno nuevo")
    if len(str(reason).strip()) < MIN_REASON:
        raise ActionError(f"indicá el motivo de la reversión (mínimo {MIN_REASON} caracteres)")
    act["status"], act["rolled_back"] = "rolled_back", {"by": by, "ts": float(now), "reason": str(reason).strip()[:300]}
    _audit(a, now, by, "rolled_back", aid, str(reason).strip()[:200])
    return act


def freeze(model, by, reason, now):
    a = _a(model)
    _internal(a, by, now, "activar el interruptor general", "approver")
    a["policy"]["frozen"] = True
    _audit(a, now, by, "frozen", detail=str(reason)[:200])


def thaw(model, by, reason, now):
    a = _a(model)
    _internal(a, by, now, "levantar el interruptor general", "approver")
    a["policy"]["frozen"] = False
    _audit(a, now, by, "thawed", detail=str(reason)[:200])


def sweep(model, now):
    """Vence las propuestas pendientes o aprobadas cuya ventana pasó. Devuelve cuántas."""
    a = _a(model)
    n = 0
    for act in a["actions"]:
        if act["status"] in ("pending", "approved", "recommended") and now > act["expires"]:
            act["status"] = "expired"
            _audit(a, now, "sistema", "expired", act["id"], "venció sin resolverse")
            n += 1
    return n


def applied(a):
    """Cambios vigentes en laboratorio: acciones ejecutadas y no revertidas."""
    return [x for x in a["actions"] if x["status"] == "executed"]
