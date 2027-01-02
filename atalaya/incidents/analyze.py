"""Análisis de incidentes: estado de cada caso, tiempos de respuesta y problemas de gestión.

Sin reloj: la hora de referencia es el último evento de la auditoría del caso o la última alerta.
"""
from ..access import audit
from . import correlate

STATE_ES = {"new": "Nuevo", "investigating": "En investigación", "contained": "Contenido", "closed": "Cerrado", "reopened": "Reabierto por actividad nueva"}


def as_of(model):
    x = model.incidents
    times = [e["ts"] for e in x["events"]] + [a["last_ts"] for a in model.detections["alerts"]]
    return max(times, default=0.0)


def analyze(model, prior=None):
    x = model.incidents
    incidents = correlate.build(model, prior)
    problems = []
    chain = audit.verify(x["events"])
    broken = [t for k, t in chain if k == "chain"]
    if broken:
        problems.append({"id": "inc:audit-chain", "severity": "high", "title": "El registro de auditoría de incidentes fue alterado",
                         "detail": "La cadena de eventos no cierra: " + "; ".join(broken[:3]) + ". No se puede confiar en el historial de los casos.", "assets": []})
    skew = [t for k, t in chain if k == "time"]
    if skew:
        problems.append({"id": "inc:audit-clock", "severity": "medium", "title": "El reloj del registro de incidentes retrocede",
                         "detail": "; ".join(skew[:3]) + ".", "assets": []})
    people = {p["id"]: p for p in x["people"]}
    ids = {i["id"] for i in incidents}
    rows, counts = [], {"new": 0, "investigating": 0, "contained": 0, "closed": 0, "reopened": 0}
    for inc in incidents:
        case = inc.pop("case")
        state = case["status"] if case else "new"
        ack = close_min = None
        if case:
            ack = max(case["opened"] - inc["start"], 0.0) / 60.0
            if case["closed"]:
                close_min = max(case["closed"]["ts"] - inc["start"], 0.0) / 60.0
                if inc["end"] > case["closed"]["ts"]:
                    state = "reopened"
                    problems.append({"id": f"inc:reopened:{inc['id']}", "severity": inc["severity"], "title": f"Hubo actividad nueva después de cerrar {inc['id']}",
                                     "detail": "Se cerró como " + case["closed"]["resolution"] + " y después llegaron alertas nuevas del mismo incidente.", "assets": inc["actors"] + inc["targets"]})
            if case["status"] == "closed":
                who = people.get(case["closed"]["by"])
                if inc["severity"] == "high" and x["policy"]["close_high_needs_lead"] and (who is None or "lead" not in who["roles"]):
                    problems.append({"id": f"inc:close-role:{inc['id']}", "severity": "high", "title": f"Un incidente de severidad alta se cerró sin responsable: {inc['id']}",
                                     "detail": f"{case['closed']['by']} lo cerró y no figura con el rol de responsable.", "assets": []})
            if case["assignee"] and case["assignee"] not in people:
                problems.append({"id": f"inc:assignee:{inc['id']}", "severity": "medium", "title": f"Incidente asignado a alguien desconocido: {inc['id']}",
                                 "detail": f"{case['assignee']} no figura en las personas.", "assets": []})
        counts[state] += 1
        rows.append(dict(inc, state=state, state_es=STATE_ES[state], assignee=case["assignee"] if case else None,
                         notes=[{"by": n["by"], "ts": n["ts"], "text": n["text"]} for n in (case["notes"] if case else [])],
                         closed=None if not (case and case["closed"]) else {"by": case["closed"]["by"], "ts": case["closed"]["ts"], "resolution": case["closed"]["resolution"], "text": case["closed"]["text"]},
                         ack_minutes=ack, close_minutes=close_min))
    orphans = [c["id"] for c in x["cases"] if c["id"] not in ids]
    if orphans:
        problems.append({"id": "inc:orphans", "severity": "low", "title": "Hay casos sin alertas que los respalden",
                         "detail": "Los casos " + ", ".join(orphans[:5]) + " ya no coinciden con ningún incidente (las alertas cambiaron o se reanalizó con otra captura).", "assets": []})
    extra = {"kind": "incidents",
             "summary": {"incidents": len(rows), **counts, "alerts": sum(r["alerts"] for r in rows), "people": len(x["people"]), "findings": 0},
             "as_of": as_of(model) or None,
             "audit": {"ok": not broken, "events": len(x["events"]), "head": audit.head(x["events"]), "problems": broken[:5]},
             "policy": dict(x["policy"]), "people": [{"id": p["id"], "name": p["name"], "org": p["org"], "roles": p["roles"]} for p in x["people"]],
             "incidents": rows}
    return problems, extra


def severity_for(row):
    """Un incidente resuelto (verdadero positivo tratado, falso positivo o riesgo aceptado) deja de sumar como hallazgo abierto."""
    if row["state"] == "closed":
        return "info"
    return row["severity"]
