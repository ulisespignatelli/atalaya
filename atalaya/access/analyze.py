"""Análisis del acceso remoto: cruza solicitudes y sesiones con la política, el modelo y la detección.

Trabaja solo con los datos del modelo (no lee el reloj): la "hora de referencia" es el último evento
registrado, que `atalaya access sweep` actualiza. Devuelve problemas (para los hallazgos) y las tablas
que viajan al informe y al frontend. Nunca incluye hashes de credenciales.
"""
from ..coverage.catalog import kind_of
from ..model import is_public
from . import audit

REMOTE_PORTS = {22: "ssh", 23: "telnet", 3389: "rdp", 5900: "vnc"}
REMOTE_PROTOCOLS = {"ssh", "telnet", "rdp", "vnc"}
SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
MAX_ROWS = 200


def as_of(ra):
    return max((e["ts"] for e in ra["events"]), default=0.0)


def _conduit(model, zone_from, zone_to):
    return any(c["from"] == zone_from and c["to"] == zone_to for c in model.conduits)


def _problem(out, pid, sev, title, detail, assets=(), request=""):
    out.append({"id": pid, "severity": sev, "title": title, "detail": detail, "assets": list(assets), "request": request})


def analyze(model):
    ra = model.remote_access
    pol = ra["policy"]
    now = as_of(ra)
    people = {p["id"]: p for p in ra["people"]}
    reqs = {r["id"]: r for r in ra["requests"]}
    sess_of = {}
    for s in ra["sessions"]:
        sess_of.setdefault(s["request"], s)
    problems = []
    by_req = {}

    def add(rid, *a, **k):
        before = len(problems)
        _problem(problems, *a, **k, request=rid)
        if rid:
            by_req.setdefault(rid, []).append(problems[before]["id"])

    chain = audit.verify(ra["events"])
    broken = [t for k, t in chain if k == "chain"]
    if broken:
        add("", "acc:audit-chain", "high", "El registro de auditoría del acceso remoto fue alterado",
            "La cadena de eventos no cierra: " + "; ".join(broken[:3]) + ". No se puede confiar en el historial de accesos.")
    skew = [t for k, t in chain if k == "time"]
    if skew:
        add("", "acc:audit-clock", "medium", "El reloj del registro de auditoría retrocede",
            "; ".join(skew[:3]) + ". Puede ser un cambio de hora del equipo o una manipulación: conviene revisarlo.")

    for p in ra["people"]:
        if p["kind"] == "third_party" and "requester" in p["roles"] and p["expires"] is None:
            add("", f"acc:no-expiry:{p['id']}", "medium", f"Cuenta de tercero sin vencimiento: {p['id']}",
                f"{p['name'] or p['id']} ({p['org'] or 'sin organización'}) puede pedir accesos sin que su cuenta tenga fecha de vencimiento. "
                "Una cuenta de un tercero debería vencer y renovarse con cada contrato u orden de trabajo.")

    for r in ra["requests"]:
        rid, tgt = r["id"], r["target"]
        asset = model.assets.get(tgt)
        who = people.get(r["requester"])
        a_ids = [tgt] if asset else []
        if who is None or "requester" not in who["roles"]:
            add(rid, f"acc:requester:{rid}", "high", f"Solicitud de alguien no habilitado: {rid}",
                f"{r['requester']} figura como solicitante de {rid} pero no está habilitado para pedir accesos.", a_ids)
        elif who["expires"] is not None and r["created"] > who["expires"]:
            add(rid, f"acc:expired-account:{rid}", "high", f"Solicitud con una cuenta vencida: {rid}",
                f"{r['requester']} pidió {rid} después de que venciera su cuenta.", a_ids)
        if asset is None:
            add(rid, f"acc:target:{rid}", "medium", f"La solicitud {rid} apunta a un equipo que no está en el modelo",
                f"El equipo {tgt} no figura en el inventario.")
        if r["method"] not in pol["methods"]:
            add(rid, f"acc:method:{rid}", "medium", f"Método no permitido en {rid}",
                f"{rid} usa {r['method']}, que la política no permite ({', '.join(pol['methods'])}).", a_ids)
        if (r["end"] - r["start"]) / 60 > pol["max_minutes"] + 0.5:
            add(rid, f"acc:duration:{rid}", "medium", f"Ventana demasiado larga en {rid}",
                f"{rid} pide {round((r['end'] - r['start']) / 60)} minutos y la política permite hasta {pol['max_minutes']}.", a_ids)
        if who and who["kind"] == "third_party" and pol["require_work_order_third_party"] and not r["work_order"]:
            add(rid, f"acc:work-order:{rid}", "medium", f"Acceso de un tercero sin orden de trabajo: {rid}",
                f"{r['requester']} no indicó la orden de trabajo de {rid}.", a_ids)
        active = r["status"] in ("approved", "completed") or rid in sess_of
        if active:
            need = pol["critical_approvals"] if (asset and _crit(model, tgt)) else pol["min_approvals"]
            if r["required"] < need:
                add(rid, f"acc:required:{rid}", "high", f"Aprobaciones insuficientes exigidas en {rid}",
                    f"{tgt} es crítico y la política pide {need} aprobación(es), pero {rid} se aprobó con {r['required']}.", a_ids)
            ok = []
            for ap in r["approvals"]:
                pa = people.get(ap["by"])
                if ap["by"] == r["requester"]:
                    add(rid, f"acc:self:{rid}", "high", f"Autoaprobación en {rid}",
                        f"{ap['by']} aprobó su propia solicitud. Quien pide el acceso no puede aprobarlo.", a_ids)
                elif pa is None or "approver" not in pa["roles"] or pa["kind"] != "internal":
                    add(rid, f"acc:approver:{rid}:{ap['by']}", "high", f"Aprobación de alguien sin permiso en {rid}",
                        f"{ap['by']} aprobó {rid} pero no es un aprobador interno.", a_ids)
                else:
                    ok.append(ap["by"])
            if len(set(ok)) < max(r["required"], need):
                add(rid, f"acc:approvals:{rid}", "high", f"Acceso sin las aprobaciones necesarias: {rid}",
                    f"{rid} tiene {len(set(ok))} aprobación(es) válida(s) de distintas personas y necesita {max(r['required'], need)}.", a_ids)
            bz = pol["broker_zone"]
            if asset and bz and asset.get("zone") and asset["zone"] != bz and not _conduit(model, bz, asset["zone"]):
                add(rid, f"acc:path:{rid}", "medium", f"No hay un camino declarado para el acceso {rid}",
                    f"{tgt} está en la zona {asset['zone']} y el modelo no declara un conducto desde la zona del broker ({bz}). "
                    "O el camino existe sin declararse, o el acceso no podría realizarse.", a_ids)

    end_ref = {}
    alerts_by = {}
    for s in ra["sessions"]:
        r = reqs.get(s["request"])
        sid = s["id"]
        if r is None:
            add("", f"acc:orphan:{sid}", "high", f"Sesión sin solicitud: {sid}", f"La sesión {sid} no corresponde a ninguna solicitud registrada.")
            continue
        rid, tgt = r["id"], r["target"]
        a_ids = [tgt] if tgt in model.assets else []
        if r["status"] in ("pending", "denied", "expired") or (r["status"] == "revoked" and s["status"] == "active"):
            add(rid, f"acc:unapproved:{sid}", "high", f"Sesión sin aprobación vigente: {sid}",
                f"La sesión {sid} existe pero {rid} está {r['status']}.", a_ids)
        grace = pol["grace_minutes"] * 60
        if s["start"] < r["start"] - grace or s["start"] > r["end"]:
            add(rid, f"acc:window:{sid}", "medium", f"Sesión iniciada fuera de la ventana aprobada: {sid}",
                f"{sid} empezó fuera de la ventana de {rid}.", a_ids)
        end = s["end"] if s["end"] is not None else max(r["end"], now)
        end_ref[sid] = end
        if s["status"] == "active" and now >= r["end"]:
            add(rid, f"acc:overdue:{sid}", "medium", f"Sesión sin cerrar fuera de su ventana: {sid}",
                f"La sesión {sid} sobre {tgt} sigue abierta y su ventana aprobada terminó. Conviene cortarla (atalaya access revoke) o cerrarla.", a_ids)
        who = people.get(r["requester"])
        if s["status"] == "closed" and who and who["kind"] == "third_party" and not s["recording_sha256"]:
            add(rid, f"acc:recording:{sid}", "medium", f"Sesión de un tercero sin grabación registrada: {sid}",
                f"{sid} cerró sin dejar el hash de su grabación: no hay forma de revisar qué se hizo.", a_ids)
        hit = [a for a in model.detections["alerts"]
               if a["ts"] <= end and a["last_ts"] >= s["start"] and tgt in (a["src"], a["dst"])]
        if hit:
            top = max(hit, key=lambda a: SEV_RANK[a["severity"]])["severity"]
            rules = sorted({a["rule"] for a in hit})
            alerts_by[sid] = (len(hit), top)
            add(rid, f"acc:alerts:{sid}", "high" if top == "high" else "medium", f"Alertas mientras había una sesión remota abierta: {sid}",
                f"Mientras la sesión {sid} de {r['requester']} estaba abierta sobre {tgt}, se dispararon {len(hit)} alerta(s) "
                f"({', '.join(rules[:4])}). Coincidieron en el tiempo: revisá la grabación antes de descartar una relación.", a_ids)

    bz = pol["broker_zone"]
    if ra["people"] or ra["requests"]:
        for f in model.flows.values():
            port, proto = f.get("port", 0), str(f.get("protocol", "")).lower()
            if not (port in REMOTE_PORTS or proto in REMOTE_PROTOCOLS):
                continue
            src, dst = model.assets.get(f["src"]), model.assets.get(f["dst"])
            if not src or not dst or kind_of(dst.get("type", "")) == "other":
                continue
            outside = (bz and src.get("zone") != bz) or (not bz and (is_public(src.get("ip", "")) or not src.get("zone")))
            if outside:
                add("", f"acc:shadow:{f['id']}", "medium", f"Acceso remoto que no pasa por el broker: {f['src']} a {f['dst']}",
                    f"{f['src']} llega a {f['dst']} por {proto or REMOTE_PORTS.get(port, port)}/{port} sin ser el broker"
                    + (f" (zona {bz})" if bz else "") + ". Todo acceso remoto a equipos de control debería pasar por él.",
                    [f["dst"]])

    rows = []
    for r in sorted(ra["requests"], key=lambda r: (-r["created"], r["id"]))[:MAX_ROWS]:
        s, who, a = sess_of.get(r["id"]), people.get(r["requester"]), model.assets.get(r["target"])
        rows.append({
            "id": r["id"], "requester": r["requester"], "requester_name": who["name"] if who else "", "org": who["org"] if who else "",
            "kind": who["kind"] if who else "unknown", "target": r["target"], "zone": (a or {}).get("zone", ""),
            "critical": bool(a and _crit(model, r["target"])), "method": r["method"], "reason": r["reason"],
            "work_order": r["work_order"], "start": r["start"], "end": r["end"], "status": r["status"],
            "required": r["required"], "approvals": [{"by": x["by"], "ts": x["ts"]} for x in r["approvals"]],
            "denial": (f'{r["denial"]["by"]}: {r["denial"]["reason"]}' if r.get("denial") else ""), "problems": by_req.get(r["id"], []),
            "session": None if s is None else {
                "id": s["id"], "start": s["start"], "end": s["end"], "status": s["status"], "source_ip": s["source_ip"],
                "commands": s["commands"], "recorded": bool(s["recording_sha256"]),
                "alerts": alerts_by.get(s["id"], (0, ""))[0], "alert_severity": alerts_by.get(s["id"], (0, ""))[1]}})
    count = lambda st: sum(1 for r in ra["requests"] if r["status"] == st)  # noqa: E731
    summary = {"people": len(ra["people"]), "requests": len(ra["requests"]), "pending": count("pending"),
               "approved": count("approved"), "completed": count("completed"), "denied": count("denied"),
               "expired": count("expired"), "revoked": count("revoked"), "sessions": len(ra["sessions"]),
               "active": sum(1 for s in ra["sessions"] if s["status"] == "active"),
               "third_party_sessions": sum(1 for s in ra["sessions"] if people.get(reqs.get(s["request"], {}).get("requester"), {}).get("kind") == "third_party"),
               "findings": 0}
    extra = {"kind": "access", "summary": summary, "as_of": now or None,
             "audit": {"ok": not broken, "events": len(ra["events"]), "head": audit.head(ra["events"]),
                       "problems": [t for _k, t in chain[:5]]},
             "policy": dict(pol),
             "people": [{"id": p["id"], "name": p["name"], "org": p["org"], "kind": p["kind"], "roles": p["roles"],
                         "expires": p["expires"], "requests": sum(1 for r in ra["requests"] if r["requester"] == p["id"])} for p in ra["people"]],
             "requests": rows}
    return problems, extra


def _crit(model, aid):
    from .broker import is_critical
    return is_critical(model, aid)
