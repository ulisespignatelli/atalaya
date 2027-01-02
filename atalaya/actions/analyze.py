"""Análisis del marco de acciones: revisa todo el historial contra la política y propone acciones.

Igual que el del broker, no lee el reloj: la hora de referencia es el último evento. Lo que revisa no
depende de que se hayan usado los comandos: si alguien edita el archivo y deja una acción "ejecutada" sin
las aprobaciones que pedía la política, aparece acá. Devuelve problemas (para los hallazgos) y el `extra`
para informe, API y frontend.
"""
from ..access import audit
from . import simulate as sim
from .manager import level_for
from .store import ActionError

MAX_ROWS = 200
MAX_SUGGESTIONS = 20
SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}


def as_of(a):
    return max((e["ts"] for e in a["events"]), default=0.0)


def _problem(out, pid, sev, title, detail, assets=(), action=""):
    out.append({"id": pid, "severity": sev, "title": title, "detail": detail, "assets": list(assets), "action": action})


def _expected(pol, act):
    """Aprobaciones que la política pide hoy para esta acción."""
    critical = act["sim"]["risk"] in ("high", "unknown") or any(z in pol["critical_zones"] for z in act["zones"])
    return critical, (pol["critical_approvals"] if critical else pol["min_approvals"])


def analyze(model, prior=None):
    a = model.actions
    pol = a["policy"]
    now = as_of(a)
    people = {p["id"]: p for p in a["people"]}
    problems, by_act = [], {}

    def add(aid, pid, sev, title, detail):
        by_act.setdefault(aid, []).append(pid)
        _problem(problems, pid, sev, title, detail, action=aid)

    chain = audit.verify(a["events"])
    broken = [t for k, t in chain if k == "chain"]
    if broken:
        add("", "act:audit-chain", "high", "El registro de auditoría de las acciones fue alterado",
            "La cadena de eventos no cierra: " + "; ".join(broken[:3]) + ". No se puede confiar en el historial de acciones.")
    skew = [t for k, t in chain if k == "time"]
    if skew:
        add("", "act:audit-clock", "medium", "El reloj del registro de acciones retrocede", "; ".join(skew[:3]) + ".")

    for act in a["actions"]:
        aid = act["id"]
        ran = act["status"] in ("executed", "rolled_back") or act["executed"] is not None
        proposer = people.get(act["proposer"])
        if proposer is None or "requester" not in proposer["roles"] or proposer["kind"] != "internal":
            add(aid, f"act:proposer:{aid}", "high", f"Acción propuesta por quien no puede hacerlo: {aid}",
                f"{act['proposer']} no figura como persona interna con rol de solicitante.")
        critical, need = _expected(pol, act)
        if ran and critical and not act["critical"]:
            add(aid, f"act:critical:{aid}", "high", f"Acción crítica marcada como no crítica: {aid}",
                "Por su costo o por las zonas que toca pedía la aprobación reforzada y quedó registrada sin ella.")
        ex = act["executed"]
        auto = ex is not None and ex["by"] == "auto"
        if ran and not auto:
            if act["required"] < need:
                add(aid, f"act:required:{aid}", "high", f"Se bajó el requisito de aprobaciones: {aid}",
                    f"La política pide {need} aprobación(es) para esta acción y la acción pedía {act['required']}.")
            by = [x["by"] for x in act["approvals"]]
            if len(set(by)) < max(act["required"], need):
                add(aid, f"act:approvals:{aid}", "high", f"Acción ejecutada con menos aprobaciones de las necesarias: {aid}",
                    f"Tiene {len(set(by))} aprobador(es) distinto(s) y hacían falta {max(act['required'], need)}.")
        for x in act["approvals"]:
            p = people.get(x["by"])
            if x["by"] == act["proposer"]:
                add(aid, f"act:self:{aid}", "high", f"Autoaprobación: {aid}", f"{x['by']} propuso y aprobó la misma acción.")
            elif p is None or "approver" not in p["roles"] or p["kind"] != "internal":
                add(aid, f"act:approver:{aid}:{x['by']}", "high", f"Aprobación de quien no puede aprobar: {aid}",
                    f"{x['by']} no figura como aprobador interno.")
        if ex is not None:
            if ex["mode"] != "lab":
                add(aid, f"act:mode:{aid}", "high", f"Acción ejecutada fuera del modo laboratorio: {aid}",
                    f"Modo registrado: {ex['mode']}. Hasta la etapa 10 no debería haber ejecuciones reales.")
            if auto and (act["level"] != "automatic" or act["critical"] or act["sim"]["risk"] != "low"):
                add(aid, f"act:auto:{aid}", "high", f"Ejecución automática que no correspondía: {aid}",
                    "Solo corre sola una acción de riesgo bajo, no crítica, en zonas con nivel automático.")
            if not auto and ex["by"] not in people:
                add(aid, f"act:executor:{aid}", "high", f"Acción ejecutada por alguien desconocido: {aid}", f"{ex['by']} no figura en las personas.")
            if act["level"] in ("recommend", "observe"):
                add(aid, f"act:level:{aid}", "high", f"Se ejecutó una acción en un nivel que solo recomienda: {aid}",
                    "Las zonas que toca estaban en 'recomendar': el cambio debía hacerlo una persona a mano.")
            if ex["ts"] > act["expires"]:
                add(aid, f"act:late:{aid}", "medium", f"Acción ejecutada después de vencer: {aid}",
                    "Se ejecutó fuera de su ventana, con aprobaciones que ya no valían.")
    times = sorted(x["executed"]["ts"] for x in a["actions"] if x["executed"])
    peak = max((sum(1 for u in times if 0 <= u - t < 3600) for t in times), default=0)
    if peak > pol["max_per_hour"]:
        add("", "act:rate", "medium", "Más ejecuciones por hora que el tope de la política",
            f"Hubo {peak} ejecuciones en una hora y el tope es {pol['max_per_hour']}.")

    sugg = suggestions(model, prior) if prior is not None else []
    rows = []
    for act in list(reversed(a["actions"]))[:MAX_ROWS]:
        ex, rb = act["executed"], act["rolled_back"]
        rows.append({
            "id": act["id"], "type": act["type"], "title": act["title"], "reason": act["reason"], "proposer": act["proposer"],
            "created": act["created"], "expires": act["expires"], "status": act["status"], "level": act["level"],
            "critical": act["critical"], "zones": act["zones"], "risk": act["sim"]["risk"], "measured": act["sim"]["measured"],
            "lost": act["sim"]["lost"], "degraded": act["sim"]["degraded"], "cuts": len(act["sim"]["cut_flows"]),
            "cut_flows": act["sim"]["cut_flows"][:10], "required": act["required"],
            "approvals": [{"by": x["by"], "ts": x["ts"]} for x in act["approvals"]],
            "rejection": f"{act['rejection']['by']}: {act['rejection']['reason']}" if act["rejection"] else "",
            "executed": {"by": ex["by"], "ts": ex["ts"], "mode": ex["mode"], "changes": len(ex["change"])} if ex else None,
            "rolled_back": f"{rb['by']}: {rb['reason']}" if rb else "", "note": act["note"],
            "problems": by_act.get(act["id"], [])})
    count = lambda st: sum(1 for x in a["actions"] if x["status"] == st)  # noqa: E731
    extra = {"kind": "actions",
             "summary": {"people": len(a["people"]), "actions": len(a["actions"]), "recommended": count("recommended"),
                         "pending": count("pending"), "approved": count("approved"), "executed": count("executed"),
                         "rolled_back": count("rolled_back"), "rejected": count("rejected"), "expired": count("expired"),
                         "done_manual": count("done_manual"), "findings": 0},
             "as_of": now if a["events"] else None,
             "audit": {"ok": not broken, "events": len(a["events"]), "head": audit.head(a["events"]), "problems": broken[:5]},
             "policy": {"mode": pol["mode"], "frozen": pol["frozen"], "autonomy": pol["autonomy"], "min_approvals": pol["min_approvals"],
                        "critical_approvals": pol["critical_approvals"], "critical_zones": pol["critical_zones"],
                        "expire_minutes": pol["expire_minutes"], "max_per_hour": pol["max_per_hour"]},
             "people": [{"id": p["id"], "name": p["name"], "org": p["org"], "roles": p["roles"]} for p in a["people"]],
             "actions": rows, "suggestions": sugg}
    return problems, extra


def suggestions(model, prior):
    """Acciones que cierran hallazgos de segmentación, con lo que costaría cada una. Solo propone bloquear flujos."""
    seg = prior.get("segmentation") or []
    done = {x["params"].get("flow") for x in model.actions["actions"]
            if x["type"] == "block_flow" and x["status"] in ("pending", "approved", "executed", "recommended")}
    out, seen = [], set()
    for f in sorted(seg, key=lambda f: (-SEV_RANK.get(f.severity, 0), f.id)):
        if f.severity not in ("high", "medium"):
            continue
        for key in f.flows:
            if key in seen or key in done:
                continue
            seen.add(key)
            try:
                r = sim.simulate(model, "block_flow", {"flow": key})
            except ActionError:
                continue
            zones = sim.zones_of(model, "block_flow", {"flow": key})
            out.append({"flow": key, "finding": f.id, "finding_severity": f.severity, "title": f.title, "risk": r["risk"],
                        "measured": r["measured"], "lost": r["lost"], "degraded": r["degraded"], "zones": zones,
                        "level": level_for(model.actions["policy"], zones)})
            if len(out) >= MAX_SUGGESTIONS:
                return out
    out.sort(key=lambda s: (sim.RANK[s["risk"]], -SEV_RANK.get(s["finding_severity"], 0), s["flow"]))
    return out
