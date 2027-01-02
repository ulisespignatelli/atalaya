"""Ciclo de vida de un acceso remoto: solicitar, aprobar, emitir la credencial, usarla, cerrar o revocar.

Todas las funciones reciben la hora (`now`) en vez de leer el reloj, para que el resultado dependa solo de
los datos (y se pueda probar). Cada paso deja un evento en el registro de auditoría encadenado.

Limite de esta etapa: quien actúa se declara (`--as`), no se autentica. La autenticación real (usuarios,
MFA, roles) llega con la etapa 10; hasta entonces este plano de control sirve para ordenar y auditar el
proceso, no para defenderse de alguien con acceso de escritura al archivo del modelo.
"""
import hashlib
import hmac
import os
import re
import secrets

from ..coverage.catalog import kind_of
from . import audit
from .store import MAX_REQUESTS, MAX_SESSIONS, MAX_TS, AccessError, normalize

MAX_FAILURES = 5
MIN_REASON = 8
_NUM = re.compile(r"(\d+)$")


def _ra(model):
    return model.remote_access


def _person(ra, pid):
    for p in ra["people"]:
        if p["id"] == pid:
            return p
    return None


def _request(ra, rid):
    for r in ra["requests"]:
        if r["id"] == rid:
            return r
    raise AccessError(f"no existe la solicitud {rid[:40]}")


def _session(ra, sid):
    for s in ra["sessions"]:
        if s["id"] == sid:
            return s
    raise AccessError(f"no existe la sesión {sid[:40]}")


def _next_id(items, prefix):
    top = 0
    for i in items:
        m = _NUM.search(i["id"])
        if m:
            top = max(top, int(m.group(1)))
    return f"{prefix}-{top + 1:04d}"


def _live(p, now, what):
    """Una persona con cuenta vencida no puede actuar."""
    if p["expires"] is not None and now > p["expires"]:
        raise AccessError(f"la cuenta de {p['id']} está vencida: no puede {what}")


def is_critical(model, asset_id):
    """Un equipo es crítico si la política lo marca, si su criticidad es alta o si es de control o pasarela."""
    a = model.assets.get(asset_id)
    if a is None:
        return False
    pol = _ra(model)["policy"]
    return (a.get("zone") in pol["critical_zones"] or a.get("criticality") == "high"
            or kind_of(a.get("type", "")) in ("controller", "gateway"))


def import_config(model, cfg, now, actor="cli"):
    """Carga personas y política desde un archivo de configuración (no toca solicitudes ni sesiones)."""
    if not isinstance(cfg, dict) or cfg.get("schema") != "atalaya.access/1":
        raise AccessError("configuración no soportada: se esperaba el esquema atalaya.access/1")
    ra = _ra(model)
    merged = {"policy": cfg.get("policy"), "people": cfg.get("people", []), "requests": ra["requests"],
              "sessions": ra["sessions"], "events": ra["events"]}
    new = normalize(merged)
    ra["policy"], ra["people"] = new["policy"], new["people"]
    audit.append(ra, now, actor, "config_imported", detail=f"{len(ra['people'])} persona(s)")
    return len(ra["people"])


def request_access(model, requester, target, method, reason, start, minutes, now, work_order=""):
    ra, pol = _ra(model), _ra(model)["policy"]
    if len(ra["requests"]) >= MAX_REQUESTS:
        raise AccessError("se llegó al tope de solicitudes: archivá las viejas antes de seguir")
    p = _person(ra, requester)
    if p is None or "requester" not in p["roles"]:
        raise AccessError(f"{requester[:40]} no está habilitado para solicitar accesos")
    _live(p, now, "solicitar accesos")
    if target not in model.assets:
        raise AccessError(f"el equipo {target[:40]} no existe en el modelo")
    method = str(method).lower()
    if method not in pol["methods"]:
        raise AccessError(f"método no permitido: {method[:20]} (permitidos: {', '.join(pol['methods'])})")
    reason = str(reason).strip()
    if len(reason) < MIN_REASON or len(reason) > 300:
        raise AccessError(f"el motivo debe tener entre {MIN_REASON} y 300 caracteres")
    work_order = str(work_order).strip()[:60]
    if p["kind"] == "third_party" and pol["require_work_order_third_party"] and not work_order:
        raise AccessError("un tercero necesita indicar la orden de trabajo")
    if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not 1 <= minutes <= pol["max_minutes"]:
        raise AccessError(f"la duración debe estar entre 1 y {pol['max_minutes']} minutos")
    if isinstance(start, bool) or not isinstance(start, (int, float)) or start != start or not 0 <= start <= MAX_TS:
        raise AccessError("el inicio pedido no es una fecha válida")
    start = float(start)
    end = start + float(minutes) * 60
    if end <= now:
        raise AccessError("la ventana pedida ya terminó")
    req = {"id": _next_id(ra["requests"], "AR"), "requester": requester, "target": target, "method": method,
           "reason": reason, "work_order": work_order, "created": float(now), "start": start, "end": end,
           "status": "pending", "required": pol["critical_approvals"] if is_critical(model, target) else pol["min_approvals"],
           "approvals": [], "denial": None, "cred": None}
    ra["requests"].append(req)
    audit.append(ra, now, requester, "requested", req["id"], detail=f"{target} por {method}, {int(minutes)} min")
    return req


def _approver(ra, who, now, what):
    p = _person(ra, who)
    if p is None or "approver" not in p["roles"] or p["kind"] != "internal":
        raise AccessError(f"{who[:40]} no puede {what}: no es un aprobador interno")
    _live(p, now, what)
    return p


def approve(model, rid, approver, now):
    ra = _ra(model)
    req = _request(ra, rid)
    _approver(ra, approver, now, "aprobar")
    if req["status"] != "pending":
        raise AccessError(f"la solicitud {rid} no está pendiente (estado: {req['status']})")
    if now >= req["end"]:
        raise AccessError("la ventana de la solicitud ya terminó")
    if approver == req["requester"]:
        raise AccessError("nadie puede aprobar su propia solicitud")
    if any(a["by"] == approver for a in req["approvals"]):
        raise AccessError(f"{approver} ya aprobó esta solicitud")
    req["approvals"].append({"by": approver, "ts": float(now)})
    done = len(req["approvals"]) >= req["required"]
    if done:
        req["status"] = "approved"
    audit.append(ra, now, approver, "approved", rid, detail=f"{len(req['approvals'])} de {req['required']}")
    return req


def deny(model, rid, approver, reason, now):
    ra = _ra(model)
    req = _request(ra, rid)
    _approver(ra, approver, now, "rechazar")
    if req["status"] != "pending":
        raise AccessError(f"la solicitud {rid} no está pendiente (estado: {req['status']})")
    req["status"], req["denial"] = "denied", {"by": approver, "ts": float(now), "reason": str(reason)[:300]}
    audit.append(ra, now, approver, "denied", rid, detail=str(reason)[:200])
    return req


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_credential(model, rid, now):
    """Emite una credencial de un solo uso. El token se devuelve una vez y solo se guarda su hash."""
    ra, pol = _ra(model), _ra(model)["policy"]
    req = _request(ra, rid)
    if req["status"] != "approved":
        raise AccessError(f"la solicitud {rid} no está aprobada (estado: {req['status']})")
    if any(s["request"] == rid for s in ra["sessions"]):
        raise AccessError("esta solicitud ya tuvo una sesión: pedí una nueva")
    grace = pol["grace_minutes"] * 60
    if now < req["start"] - grace or now >= req["end"]:
        raise AccessError("fuera de la ventana aprobada: la credencial solo se emite dentro de ella")
    again = req["cred"] is not None
    token = secrets.token_urlsafe(32)
    req["cred"] = {"hash": _hash(token), "expires": req["end"], "used": False, "failures": 0}
    audit.append(ra, now, "broker", "credential_reissued" if again else "credential_issued", rid)
    return token, req["end"]


def start_session(model, rid, token, now, source_ip=""):
    ra, pol = _ra(model), _ra(model)["policy"]
    req = _request(ra, rid)
    cred = req["cred"]
    if len(ra["sessions"]) >= MAX_SESSIONS:
        raise AccessError("se llegó al tope de sesiones: archivá las viejas antes de seguir")

    def reject(why):
        if cred is not None:
            cred["failures"] += 1
            if cred["failures"] >= MAX_FAILURES:
                req["cred"] = None
                audit.append(ra, now, "broker", "credential_locked", rid, detail="demasiados intentos fallidos")
        audit.append(ra, now, "broker", "credential_rejected", rid, detail=why)
        raise AccessError("credencial inválida, usada o vencida")

    if cred is None:
        reject("no hay credencial vigente")
    if cred["used"]:
        reject("la credencial ya se usó")
    if req["status"] != "approved":
        reject(f"la solicitud está {req['status']}")
    if now >= cred["expires"] or now < req["start"] - pol["grace_minutes"] * 60:
        reject("fuera de la ventana")
    if not isinstance(token, str) or not hmac.compare_digest(_hash(token), cred["hash"]):
        reject("el token no coincide")
    cred["used"] = True
    s = {"id": _next_id(ra["sessions"], "S"), "request": rid, "start": float(now), "end": None, "status": "active",
         "source_ip": str(source_ip)[:64], "commands": None, "recording_sha256": ""}
    ra["sessions"].append(s)
    audit.append(ra, now, req["requester"], "session_started", rid, s["id"], detail=f"desde {s['source_ip'] or 'origen no informado'}")
    return s


def _file_sha256(path):
    if not os.path.isfile(path):
        raise AccessError("la grabación no es un archivo")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def close_session(model, sid, now, recording=None, commands=None, actor="broker"):
    ra = _ra(model)
    s = _session(ra, sid)
    if s["status"] != "active":
        raise AccessError(f"la sesión {sid} no está activa")
    if recording:
        s["recording_sha256"] = _file_sha256(recording)
    if commands is not None:
        if isinstance(commands, bool) or not isinstance(commands, int) or commands < 0:
            raise AccessError("la cantidad de comandos debe ser un entero no negativo")
        s["commands"] = commands
    s["end"], s["status"] = float(now), "closed"
    _request(ra, s["request"])["status"] = "completed"
    audit.append(ra, now, actor, "session_closed", s["request"], sid,
                 detail="con grabación" if s["recording_sha256"] else "sin grabación registrada")
    return s


def revoke(model, rid, by, reason, now):
    """Corta un acceso: anula la credencial y marca las sesiones activas como revocadas."""
    ra = _ra(model)
    _request(ra, rid)
    _approver(ra, by, now, "revocar")
    return revoke_checked(model, rid, by, reason, now)


def revoke_checked(model, rid, by, reason, now):
    """Corta el acceso sin verificar quién lo pide: lo usa el marco de acciones, que ya exigió sus propias
    aprobaciones. Quien llama es responsable de haber autorizado."""
    ra = _ra(model)
    req = _request(ra, rid)
    if req["status"] in ("denied", "expired", "revoked", "completed"):
        raise AccessError(f"la solicitud {rid} ya terminó (estado: {req['status']})")
    req["status"], req["cred"] = "revoked", None
    for s in ra["sessions"]:
        if s["request"] == rid and s["status"] == "active":
            s["status"], s["end"] = "revoked", float(now)
    audit.append(ra, now, by, "revoked", rid, detail=str(reason)[:200])
    return req


def sweep(model, now):
    """Vence lo que pasó de su ventana y deja una marca de hora en el registro. Devuelve (vencidas, activas fuera de ventana)."""
    ra = _ra(model)
    expired = overdue = 0
    live = {x["request"] for x in ra["sessions"] if x["status"] == "active"}
    for req in ra["requests"]:
        if req["status"] in ("pending", "approved") and now >= req["end"] and req["id"] not in live:
            req["status"], req["cred"] = "expired", None
            expired += 1
            audit.append(ra, now, "broker", "expired", req["id"])
    for s in ra["sessions"]:
        if s["status"] == "active" and now >= _request(ra, s["request"])["end"]:
            overdue += 1
    audit.append(ra, now, "broker", "sweep", detail=f"{expired} vencida(s), {overdue} sesión(es) activa(s) fuera de ventana")
    return expired, overdue
