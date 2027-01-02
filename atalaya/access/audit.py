"""Registro de auditoría encadenado.

Cada evento lleva el hash del anterior, así que cambiar, borrar o reordenar un evento del medio rompe
la cadena y `verify` lo detecta. Es evidencia de manipulación parcial, no una firma: quien reescriba el
archivo entero puede rehacer la cadena. Por eso conviene anotar el hash final (`head`) en otro lugar,
y la etapa 10 lo llevará a una base de datos con control de acceso.
"""
import hashlib
import json

GENESIS = "0" * 64
MAX_EVENTS = 20000


def _digest(ev):
    core = {k: ev[k] for k in ("seq", "ts", "actor", "action", "request", "session", "detail", "prev")}
    raw = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def head(events):
    return events[-1]["hash"] if events else GENESIS


def append(ra, ts, actor, action, request="", session="", detail=""):
    """Agrega un evento al final de la cadena y lo devuelve."""
    from .store import AccessError
    if len(ra["events"]) >= MAX_EVENTS:
        raise AccessError("el registro de auditoría llegó a su tope: archivalo antes de seguir")
    ev = {"seq": len(ra["events"]) + 1, "ts": float(ts), "actor": str(actor)[:80], "action": action[:40],
          "request": str(request)[:64], "session": str(session)[:64], "detail": str(detail)[:300], "prev": head(ra["events"])}
    ev["hash"] = _digest(ev)
    ra["events"].append(ev)
    return ev


def verify(events):
    """Devuelve una lista de (tipo, texto): 'chain' si la cadena está rota, 'time' si el reloj retrocede."""
    problems = []
    prev, last_ts = GENESIS, None
    for i, ev in enumerate(events, 1):
        if ev["seq"] != i:
            problems.append(("chain", f"el evento {i} figura con el número {ev['seq']}: falta o sobra un evento"))
        if ev["prev"] != prev:
            problems.append(("chain", f"el evento {i} no continúa al anterior: se modificó o se quitó algo antes"))
        if _digest(ev) != ev["hash"]:
            problems.append(("chain", f"el contenido del evento {i} no coincide con su hash: fue modificado"))
        if last_ts is not None and ev["ts"] < last_ts:
            problems.append(("time", f"el evento {i} tiene una hora anterior a la del evento previo"))
        prev, last_ts = ev["hash"], ev["ts"]
        if len(problems) >= 20:
            break
    return problems
