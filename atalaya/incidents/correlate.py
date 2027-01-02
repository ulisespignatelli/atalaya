"""Correlación: junta alertas sueltas en incidentes y los enriquece con todo lo que el modelo sabe.

Un incidente es un grupo de alertas de la red que comparten un equipo (origen o destino) y están separadas
por menos de `gap_minutes`. La relación es transitiva: si A toca a B y B toca a C, forman uno solo. Las
alertas físicas (invariantes) no llevan la hora de la red —sus series tienen tiempo relativo—, así que no se
ubican en la línea de tiempo: se vinculan por equipo alcanzable y se dice explícitamente.

No lee el reloj ni modifica el modelo. Lo que devuelve son datos para los hallazgos, el informe, la API y el frontend.
"""
import hashlib
import re
import shlex

SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
MAX_INCIDENTS = 100
MAX_TIMELINE = 80
_TID = re.compile(r"\bT0\d{3}\b")

# Técnicas de MITRE ATT&CK for ICS más comunes en redes eléctricas: nombre, táctica y orden en la cadena de ataque.
TACTICS = ("Initial Access", "Discovery", "Lateral Movement", "Execution", "Impair Process Control",
           "Inhibit Response Function", "Evasion", "Impact")
TACTIC_ES = {"Initial Access": "Acceso inicial", "Discovery": "Reconocimiento", "Lateral Movement": "Movimiento lateral",
             "Execution": "Ejecución", "Impair Process Control": "Afectar el control del proceso",
             "Inhibit Response Function": "Inhibir la respuesta", "Evasion": "Evasión", "Impact": "Impacto", "Other": "Otra"}
TECH = {"T0883": ("Internet Accessible Device", "Initial Access"), "T0822": ("External Remote Services", "Initial Access"),
        "T0846": ("Remote System Discovery", "Discovery"), "T0888": ("Remote System Information Discovery", "Discovery"),
        "T0843": ("Program Download", "Lateral Movement"), "T0812": ("Default Credentials", "Lateral Movement"),
        "T0858": ("Change Operating Mode", "Execution"), "T0853": ("Scripting", "Execution"),
        "T0855": ("Unauthorized Command Message", "Impair Process Control"), "T0836": ("Modify Parameter", "Impair Process Control"),
        "T0816": ("Device Restart/Shutdown", "Inhibit Response Function"), "T0814": ("Denial of Service", "Inhibit Response Function"),
        "T0856": ("Spoof Reporting Message", "Evasion"), "T0832": ("Manipulation of View", "Impact"),
        "T0831": ("Manipulation of Control", "Impact"), "T0826": ("Loss of Availability", "Impact")}


def _key(a):
    return a["src"] or a["src_ip"], a["dst"] or a["dst_ip"]


def cluster(model):
    """Agrupa las alertas de la red. Devuelve una lista de {id, alerts} ordenada por hora de inicio."""
    alerts = sorted(model.detections["alerts"], key=lambda a: (a["ts"], a["rule"], a["src"], a["dst"]))
    gap = model.incidents["policy"]["gap_minutes"] * 60.0
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    last = {}  # equipo -> índice de la última alerta que lo tocó
    end = {}   # equipo -> hora en que terminó esa alerta
    for i, a in enumerate(alerts):
        for asset in set(_key(a)):
            if not asset:
                continue
            if asset in last and a["ts"] - end[asset] <= gap:
                parent[find(i)] = find(last[asset])
            last[asset], end[asset] = i, max(a["last_ts"], end.get(asset, 0.0))
    groups = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)
    out = []
    for g in groups.values():
        first = g[0]
        raw = f"{first['rule']}|{_key(first)[0]}|{_key(first)[1]}|{first['ts']:.3f}"
        out.append({"id": "INC-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8], "alerts": g})
    out.sort(key=lambda c: (c["alerts"][0]["ts"], c["id"]))
    return out[:MAX_INCIDENTS]


def severity_of(alerts):
    return max((a["severity"] for a in alerts), key=lambda s: SEV_RANK.get(s, 0), default="info")


def _techniques(model, rules):
    meta = {r["id"]: r for r in model.detections["rules"]}
    seen = {}
    for rid in rules:
        for ref in meta.get(rid, {}).get("refs", []):
            for tid in _TID.findall(ref):
                name, tactic = TECH.get(tid, (tid, "Other"))
                seen.setdefault(tid, {"id": tid, "name": name, "tactic": tactic, "tactic_es": TACTIC_ES[tactic], "rules": []})
                if rid not in seen[tid]["rules"]:
                    seen[tid]["rules"].append(rid)
    order = {t: i for i, t in enumerate(TACTICS)}
    return sorted(seen.values(), key=lambda t: (order.get(t["tactic"], 99), t["id"]))


def _prior(prior, name):
    p = (prior or {}).get(name)
    return p if p is not None else []


def _extra(prior, name):
    return getattr(_prior(prior, name), "extra", None) or {}


def _impact(actors, targets, prior):
    """Daño posible según las simulaciones de consecuencias (es un potencial, no algo que ya pasó)."""
    scen = {s["id"]: s for s in _extra(prior, "consequence").get("scenarios", [])}
    best = None
    for a in actors:
        s = scen.get(f"entry:{a}")
        if s and (best is None or s["unserved_mw"] > best["unserved_mw"]):
            best = dict(s, basis=f"si {a} controlara a la vez lo que alcanza")
    if best is None:
        for t in targets:
            s = scen.get(f"direct:{t}")
            if s and (best is None or s["unserved_mw"] > best["unserved_mw"]):
                best = dict(s, basis=f"si se pierde el control de {t}")
    if best is None:
        return None
    return {"unserved_mw": best["unserved_mw"], "unserved_pct": best["unserved_pct"], "severity": best["severity"] or "info",
            "collapsed": best["collapsed"], "basis": best["basis"], "reach": sorted(best["assets"])}


def _quote(*parts):
    return " ".join(shlex.quote(str(p)) for p in parts)


def build(model, prior=None):
    """Incidentes enriquecidos."""
    ra, ac = model.remote_access, model.actions
    cases = {c["id"]: c for c in model.incidents["cases"]}
    grace = 600.0
    iso = {s["id"]: s for s in _extra(prior, "isolation").get("scenarios", [])}
    sugg = _extra(prior, "actions").get("suggestions", [])
    req_of = {r["id"]: r for r in ra["requests"]}
    out = []
    for c in cluster(model):
        alerts = c["alerts"]
        actors = sorted({a["src"] or a["src_ip"] for a in alerts if a["src"] or a["src_ip"]})
        targets = sorted({a["dst"] or a["dst_ip"] for a in alerts if a["dst"] or a["dst_ip"]})
        assets = sorted(set(actors) | set(targets))
        start, end = alerts[0]["ts"], max(a["last_ts"] for a in alerts)
        rules = {}
        for a in alerts:
            rules[a["rule"]] = rules.get(a["rule"], 0) + a["count"]
        techniques = _techniques(model, rules)
        impact = _impact(actors, targets, prior)
        reach = set(assets) | set(impact["reach"] if impact else [])
        timeline = [{"ts": a["ts"], "kind": "alert", "severity": a["severity"], "text":
                     f"{a['rule']}: {a['src'] or a['src_ip']} → {a['dst'] or a['dst_ip']} ({a['protocol']}"
                     f"{', ' + a['function'] if a['function'] else ''}) ×{a['count']}"} for a in alerts]
        sessions = []
        for s in ra["sessions"]:
            req = req_of.get(s["request"])
            if not req or req["target"] not in assets:
                continue
            s_end = s["end"] if s["end"] is not None else float("inf")
            if s["start"] <= end + grace and s_end >= start - grace:
                sessions.append({"id": s["id"], "request": req["id"], "requester": req["requester"], "target": req["target"],
                                 "start": s["start"], "end": s["end"], "status": s["status"], "source_ip": s["source_ip"]})
                timeline.append({"ts": s["start"], "kind": "session", "severity": "info", "text":
                                 f"Sesión remota {s['id']} ({req['requester']} → {req['target']}, {req['method']}) iniciada"})
                if s["end"] is not None:
                    timeline.append({"ts": s["end"], "kind": "session", "severity": "info", "text":
                                     f"Sesión remota {s['id']} {'revocada' if s['status'] == 'revoked' else 'cerrada'}"})
        related_actions = []
        for act in ac["actions"]:
            p = act["params"]
            touched = set(p.get("assets", [])) | set(p.get("zones", []))
            if act["type"] == "block_flow":
                touched |= set(p["flow"].replace(":", ">").split(">")[:2])
            elif act["type"] == "revoke_access":
                touched.add(req_of.get(p["request"], {}).get("target", ""))
            zones = {model.zone_of(a) for a in assets}
            if touched & (set(assets) | zones) and (act["created"] >= start - grace or (act["executed"] or {}).get("ts", 0) >= start):
                related_actions.append({"id": act["id"], "title": act["title"], "status": act["status"], "risk": act["sim"]["risk"]})
                for e in ac["events"]:
                    if e["request"] == act["id"] and e["ts"] >= start - grace:
                        timeline.append({"ts": e["ts"], "kind": "action", "severity": "info", "text": f"Acción {act['id']} {e['action']}: {e['detail']}"[:300]})
        timeline.sort(key=lambda t: (t["ts"], t["kind"]))
        physics = [{"invariant": p["invariant"], "severity": p["severity"], "asset": p["asset"], "samples": p["samples"]}
                   for p in model.physical["alerts"] if p["asset"] in reach]
        seen_inv, phys = set(), []
        for p in physics:
            if (p["invariant"], p["asset"]) not in seen_inv:
                seen_inv.add((p["invariant"], p["asset"]))
                phys.append(p)
        related = []
        for name in ("segmentation", "drift", "consequence", "access", "coverage"):
            for f in _prior(prior, name):
                if set(f.assets) & set(assets):
                    related.append({"engine": name, "id": f.id, "severity": f.severity, "title": f.title})
        sev = severity_of(alerts)
        case = cases.get(c["id"])
        steps = []
        for a in actors:
            row = iso.get(f"contain:{a}")
            if row:
                lost = [k for k, v in row["status"].items() if v["status"] == "lost"]
                deg = [k for k, v in row["status"].items() if v["status"] == "degraded"]
                cost = "sin funciones afectadas" if not (lost or deg) else f"pierde {len(lost)}, degrada {len(deg)} función(es)"
                steps.append({"kind": "contain", "text": f"Contener {a} (simulado: {cost}).",
                              "command": "python -m atalaya actions propose --by <usuario> --type isolate " + _quote("--asset", a)
                              + " --reason " + shlex.quote(f"Contener {a} por el incidente {c['id']}")})
        for g in sugg:
            if g["flow"].split(">")[0] in actors:
                steps.append({"kind": "block", "text": f"Bloquear {g['flow']} (riesgo {g['risk']}).",
                              "command": "python -m atalaya actions propose --by <usuario> --type block_flow " + _quote("--flow", g["flow"])
                              + " --reason " + shlex.quote(f"Cerrar el flujo del incidente {c['id']}")})
        for s in sessions:
            if s["status"] == "active":
                steps.append({"kind": "revoke", "text": f"Hay una sesión remota abierta sobre {s['target']} ({s['id']}): evaluar cortarla.",
                              "command": "python -m atalaya actions propose --by <usuario> --type revoke_access " + _quote("--request", s["request"])
                              + " --reason " + shlex.quote(f"Sesión abierta durante el incidente {c['id']}")})
        if phys:
            steps.append({"kind": "verify", "text": "Confirmar con operación las lecturas de " + ", ".join(sorted({p["asset"] for p in phys}))
                          + ": las invariantes físicas indican posible falsificación o falla.", "command": ""})
        caps = sorted({a["capture"] for a in alerts if a["capture"]})
        if caps:
            steps.append({"kind": "evidence", "text": "Conservar la evidencia: " + ", ".join(caps) + ".", "command": ""})
        out.append({"id": c["id"], "severity": sev, "start": start, "end": end, "alerts": len(alerts),
                    "events": sum(a["count"] for a in alerts), "actors": actors, "targets": targets,
                    "zones": sorted({z for z in (model.zone_of(a) for a in assets) if z}),
                    "rules": [{"id": r, "count": n} for r, n in sorted(rules.items())], "techniques": techniques,
                    "impact": impact, "sessions": sessions, "actions": related_actions, "physics": phys,
                    "related": related[:12], "steps": steps, "timeline": timeline[:MAX_TIMELINE], "captures": caps,
                    "case": case})
    return out
