"""Informe HTML autocontenido (sin recursos externos, con CSP estricta) y salida JSON."""
import html
import json
import os
from datetime import datetime, timezone

from .engines import REGISTRY, SEVERITIES

T = {
    "es": {
        "title": "Atalaya: informe de la planta", "model": "Modelo", "zones": "Zonas",
        "assets": "Activos", "flows": "Flujos", "findings": "Hallazgos",
        "map": "Mapa por zonas",
        "hint": "Arriba, los niveles más altos de Purdue (IT y terceros); abajo, la planta. "
                "Línea continua: observado. Punteada: solo declarado. En rojo y naranja, flujos con hallazgos.",
        "none": "Sin hallazgos: lo observado coincide con lo declarado y con la segmentación.",
        "assets_t": "Activos", "flows_t": "Flujos", "name": "Nombre", "ip": "IP", "zone": "Zona",
        "type": "Tipo", "vendor": "Fabricante", "src": "Origen", "dst": "Destino",
        "proto": "Protocolo", "state": "Estado", "decl": "declarado", "obs": "observado",
        "cmds": "órdenes", "nozone": "Sin zona", "sev": {"high": "ALTA", "medium": "MEDIA",
                                                         "low": "BAJA", "info": "INFO"},
        "foot": "Atalaya analiza evidencia ya recolectada. No envía tráfico ni escanea ninguna red.",
        "toomany": "Demasiados activos para dibujar el mapa.", "inferred": "(inferido)",
        "cq": "Consecuencias físicas",
        "cq_hint": "Qué pasa con el suministro si se pierde el control de cada equipo. Caso base: "
                   "{mw} MW de carga. Una \"entrada expuesta\" es un equipo no confiable junto con "
                   "todo lo que alcanza (peor caso, con movimiento lateral).",
        "cq_scn": "Escenario", "cq_kind": "Tipo", "cq_assets": "Equipos", "cq_lost": "Sin servicio",
        "cq_extra": "Efectos en la red", "cq_entry": "entrada expuesta", "cq_direct": "control directo",
        "cq_collapse": "colapso (el flujo de potencia no converge)", "cq_over": "sobrecarga",
        "cq_volt": "tensión fuera de rango",
        "iso": "Aislamiento y recuperación",
        "iso_hint": "Qué funciones siguen, quedan degradadas (operación manual) o se pierden al cortar "
                    "partes de la red, y en qué orden se recupera cada una.",
        "iso_scn": "Escenario", "iso_cut": "Cortes", "iso_ok": "Siguen", "iso_deg": "Degradadas",
        "iso_lost": "Perdidas", "iso_detail": "Afectadas", "iso_rec": "Orden de recuperación",
        "iso_fn": "Función", "iso_min": "Min propios", "iso_fin": "Lista al minuto", "iso_rto": "RTO",
        "iso_met": "¿Cumple?", "iso_yes": "sí", "iso_no": "NO",
        "det": "Detección en la red", "det_hint": "Reglas de detección aplicadas a las capturas, con su cantidad de alertas. Cada regla trae sus propias pruebas.",
        "det_rule": "Regla", "det_sev": "Severidad", "det_alerts": "Alertas", "det_events": "Eventos", "det_hosts": "Orígenes",
        "det_info": "eventos analizados en",
        "acc": "Acceso remoto", "acc_hint": "Quién pidió entrar a qué equipo, con qué aprobación y qué pasó durante la sesión. Atalaya decide y registra; no transporta el tráfico de la sesión.",
        "acc_sum": "solicitudes", "acc_id": "Solicitud", "acc_who": "Quién", "acc_target": "Equipo", "acc_window": "Ventana", "acc_status": "Estado",
        "acc_appr": "Aprobaciones", "acc_audit_ok": "Registro de auditoría íntegro", "acc_audit_bad": "Registro de auditoría ALTERADO",
        "acc_events": "eventos", "acc_head": "hash final",
        "rk": "Riesgo OT", "rk_hint": "Índice de 0 a 100 (más alto es peor) que combina cinco componentes. Sirve para priorizar y comparar en el tiempo; no es una probabilidad.",
        "rk_comp": "Componente", "rk_val": "Valor", "rk_w": "Peso", "rk_pts": "Puntos", "rk_plan": "Plan de reducción (acumulativo)",
        "rk_cost": "Pérdida posible simulada", "rk_trend": "Respecto de la última foto", "rk_step": "Paso", "rk_after": "Índice después",
        "in": "Incidentes", "in_hint": "Las alertas sueltas agrupadas por equipo y por hora, con la cadena de ataque, el daño posible y qué hacer. El daño es un potencial simulado, no algo que ya ocurrió.",
        "in_id": "Incidente", "in_who": "Origen → destino", "in_state": "Estado", "in_alerts": "Alertas", "in_chain": "Cadena de ataque", "in_mw": "Daño posible",
        "in_sum": "incidentes", "in_steps": "Próximos pasos",
        "ac": "Acciones de contención", "ac_hint": "Cada acción se mide antes (qué funciones cuesta) y pasa por el nivel de autonomía de las zonas que toca. En esta versión solo corre en modo laboratorio: registra el cambio y no toca ningún equipo.",
        "ac_sum": "acciones", "ac_id": "Acción", "ac_level": "Nivel", "ac_risk": "Riesgo", "ac_cost": "Costo", "ac_sugg": "Sugeridas para cerrar hallazgos",
        "ac_flow": "Flujo", "ac_lost": "pierde", "ac_deg": "degrada", "ac_frozen": "INTERRUPTOR GENERAL ACTIVADO",
        "cov": "Cobertura de detección", "cov_hint": "Qué técnicas de ataque tiene cada equipo sin ningún detector que las vigile, ordenado por prioridad (daño posible, huecos y exposición). Es una estimación: una regla cubre un equipo si podría dispararse con el tráfico que el modelo conoce de él.",
        "cov_asset": "Equipo", "cov_pct": "Cobertura", "cov_prio": "Prioridad", "cov_mw": "MW en juego", "cov_gaps": "Sin detección para",
        "cov_sum": "técnicas esperadas cubiertas", "cov_none": "sin huecos",
        "phy": "Proceso físico", "phy_hint": "Invariantes físicas evaluadas sobre series de tiempo. Un episodio es un tramo seguido en que la señal viola la invariante.",
        "phy_inv": "Invariante", "phy_eps": "Episodios", "phy_samples": "Muestras", "phy_peak": "Desvío máx.",
        "phy_info": "filas analizadas en", "phy_eval": "Medición con etiquetas", "phy_det": "ataques detectados",
        "phy_ttd": "tiempo medio hasta detectar", "phy_false": "episodios sin ataque",
    },
    "en": {
        "title": "Atalaya: plant report", "model": "Model", "zones": "Zones",
        "assets": "Assets", "flows": "Flows", "findings": "Findings", "map": "Zone map",
        "hint": "Top: highest Purdue levels (IT and third parties); bottom: the plant. "
                "Solid line: observed. Dashed: declared only. Red and orange: flows with findings.",
        "none": "No findings: what was observed matches what was declared and the segmentation.",
        "assets_t": "Assets", "flows_t": "Flows", "name": "Name", "ip": "IP", "zone": "Zone",
        "type": "Type", "vendor": "Vendor", "src": "Source", "dst": "Destination",
        "proto": "Protocol", "state": "State", "decl": "declared", "obs": "observed",
        "cmds": "commands", "nozone": "No zone", "sev": {"high": "HIGH", "medium": "MEDIUM",
                                                         "low": "LOW", "info": "INFO"},
        "foot": "Atalaya analyzes evidence that has already been collected. It never sends traffic or scans any network.",
        "toomany": "Too many assets to draw the map.", "inferred": "(inferred)",
        "cq": "Physical consequences",
        "cq_hint": "What happens to supply if each device is taken over. Base case: {mw} MW of load. "
                   "An \"exposed entry\" is an untrusted device plus everything it can reach "
                   "(worst case, with lateral movement).",
        "cq_scn": "Scenario", "cq_kind": "Type", "cq_assets": "Devices", "cq_lost": "Unserved",
        "cq_extra": "Grid effects", "cq_entry": "exposed entry", "cq_direct": "direct control",
        "cq_collapse": "collapse (power flow does not converge)", "cq_over": "overload",
        "cq_volt": "voltage out of range",
        "iso": "Isolation and recovery",
        "iso_hint": "Which functions keep running, run degraded (manual operation) or are lost when "
                    "parts of the network are cut, and the order in which each one recovers.",
        "iso_scn": "Scenario", "iso_cut": "Cuts", "iso_ok": "Running", "iso_deg": "Degraded",
        "iso_lost": "Lost", "iso_detail": "Affected", "iso_rec": "Recovery order",
        "iso_fn": "Function", "iso_min": "Own min", "iso_fin": "Ready at minute", "iso_rto": "RTO",
        "iso_met": "Met?", "iso_yes": "yes", "iso_no": "NO",
        "det": "Network detection", "det_hint": "Detection rules applied to the captures, with their alert counts. Each rule ships its own tests.",
        "det_rule": "Rule", "det_sev": "Severity", "det_alerts": "Alerts", "det_events": "Events", "det_hosts": "Sources",
        "det_info": "events analysed in",
        "acc": "Remote access", "acc_hint": "Who asked to reach which asset, with what approval and what happened during the session. Atalaya decides and records; it does not carry the session traffic.",
        "acc_sum": "requests", "acc_id": "Request", "acc_who": "Who", "acc_target": "Asset", "acc_window": "Window", "acc_status": "Status",
        "acc_appr": "Approvals", "acc_audit_ok": "Audit log intact", "acc_audit_bad": "Audit log TAMPERED",
        "acc_events": "events", "acc_head": "final hash",
        "rk": "OT risk", "rk_hint": "A 0 to 100 index (higher is worse) combining five components. It is for prioritising and comparing over time; it is not a probability.",
        "rk_comp": "Component", "rk_val": "Value", "rk_w": "Weight", "rk_pts": "Points", "rk_plan": "Reduction plan (cumulative)",
        "rk_cost": "Simulated possible loss", "rk_trend": "Since the last snapshot", "rk_step": "Step", "rk_after": "Index after",
        "in": "Incidents", "in_hint": "Loose alerts grouped by asset and time, with the attack chain, the possible damage and what to do. The damage is a simulated potential, not something that already happened.",
        "in_id": "Incident", "in_who": "Source → target", "in_state": "Status", "in_alerts": "Alerts", "in_chain": "Attack chain", "in_mw": "Possible damage",
        "in_sum": "incidents", "in_steps": "Next steps",
        "ac": "Containment actions", "ac_hint": "Each action is measured first (which functions it costs) and goes through the autonomy level of the zones it touches. This version only runs in lab mode: it records the change and touches no equipment.",
        "ac_sum": "actions", "ac_id": "Action", "ac_level": "Level", "ac_risk": "Risk", "ac_cost": "Cost", "ac_sugg": "Suggested to close findings",
        "ac_flow": "Flow", "ac_lost": "loses", "ac_deg": "degrades", "ac_frozen": "MASTER SWITCH ON",
        "cov": "Detection coverage", "cov_hint": "Which attack techniques each asset has with no detector watching for them, ranked by priority (possible damage, gaps and exposure). It is an estimate: a rule covers an asset if it could fire on the traffic the model knows about it.",
        "cov_asset": "Asset", "cov_pct": "Coverage", "cov_prio": "Priority", "cov_mw": "MW at stake", "cov_gaps": "No detection for",
        "cov_sum": "expected techniques covered", "cov_none": "no gaps",
        "phy": "Physical process", "phy_hint": "Physical invariants evaluated over time series. An episode is a stretch in which a signal keeps violating an invariant.",
        "phy_inv": "Invariant", "phy_eps": "Episodes", "phy_samples": "Samples", "phy_peak": "Max deviation",
        "phy_info": "rows analysed in", "phy_eval": "Measured with labels", "phy_det": "attacks detected",
        "phy_ttd": "mean time to detect", "phy_false": "episodes without attack",
    },
}


def results_payload(model, results):
    findings = {n: [f.to_dict() for f in fs] for n, fs in results.items()}
    sev = {s: sum(1 for fs in findings.values() for f in fs if f["severity"] == s)
           for s in SEVERITIES}
    return {"tool": "atalaya", "model_name": model.meta.get("name", ""),
            "summary": {"zones": len(model.zones), "assets": len(model.assets),
                        "flows": len(model.flows), "findings": sev},
            "engines": {n: dict({"title": REGISTRY[n].title, "findings": fs},
                                **({"extra": results[n].extra} if getattr(results[n], "extra", None) else {}))
                        for n, fs in findings.items()}}


def _band_order(model):
    ranked = sorted(model.zones, key=lambda z: (model.zone_rank(z) is None,
                                                -(model.zone_rank(z) or 0), z))
    return ranked + ["__none__"]


def _map(model, payload, t):
    e = html.escape
    if len(model.assets) > 80:
        return f"<p>{e(t['toomany'])}</p>"
    sev_rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
    asset_sev, flow_sev = {}, {}
    for eng in payload["engines"].values():
        for f in eng["findings"]:
            s = sev_rank[f["severity"]]
            if s < 2:
                continue
            for a in f["assets"]:
                asset_sev[a] = max(asset_sev.get(a, 0), s)
            for k in f["flows"]:
                flow_sev[k] = max(flow_sev.get(k, 0), s)

    W, NW, NH, PER = 900, 150, 28, 5
    gx = (W - 2 * 32 - PER * NW) / (PER - 1)
    pos, bands, y = {}, [], 10
    for zid in _band_order(model):
        members = sorted(a for a, rec in model.assets.items()
                         if (rec.get("zone") or "__none__") == zid or
                         (zid == "__none__" and rec.get("zone") not in model.zones))
        if zid != "__none__" and not members:
            continue
        if zid == "__none__" and not members:
            continue
        rows = -(-len(members) // PER)
        h = 34 + rows * 44 + 4
        label = t["nozone"] if zid == "__none__" else (model.zones[zid].get("name") or zid)
        extra = "" if zid == "__none__" else (model.zones[zid].get("purdue") or "")
        if zid != "__none__" and model.zones[zid].get("purdue_inferred") and extra:
            extra += " " + t["inferred"]
        bands.append((y, h, label, extra))
        for i, aid in enumerate(members):
            r, c = divmod(i, PER)
            pos[aid] = (32 + c * (NW + gx), y + 34 + r * 44)
        y += h + 12
    height = y + 6
    out = [f'<svg viewBox="0 0 {W} {height:.0f}" role="img" aria-label="{e(t["map"])}">']
    labels = []
    for by, bh, label, extra in bands:
        out.append(f'<rect x="8" y="{by}" width="{W - 16}" height="{bh}" rx="8" fill="#f3f5f8" stroke="#dde3ea"/>')
        labels.append(f'<text x="20" y="{by + 20}" font-size="13" font-weight="600" fill="#1c2430" '
                      f'paint-order="stroke" stroke="#f3f5f8" stroke-width="6" stroke-linejoin="round">{e(label)}'
                      f'<tspan font-weight="400" fill="#6b7686">  {e(extra)}</tspan></text>')
    colors = {3: "#e5484d", 2: "#d9822b"}
    for f in model.flows.values():
        if f["src"] not in pos or f["dst"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[f["src"]], pos[f["dst"]]
        s = flow_sev.get(f"{f['src']}>{f['dst']}:{f['port']}", 0)
        color = colors.get(s, "#9aa4b2")
        dash = "" if f["observed"] else ' stroke-dasharray="5 4"'
        tip = f"{f['src']} → {f['dst']} {f.get('protocol', '')}/{f['port']}"
        out.append(f'<line x1="{x1 + NW / 2:.0f}" y1="{y1 + NH / 2:.0f}" x2="{x2 + NW / 2:.0f}" '
                   f'y2="{y2 + NH / 2:.0f}" stroke="{color}" stroke-width="{2 if s else 1.2}"{dash} '
                   f'opacity="0.85"><title>{e(tip)}</title></line>')
    out.extend(labels)
    for aid, (x, ny) in pos.items():
        a = model.assets[aid]
        s = asset_sev.get(aid, 0)
        stroke = colors.get(s, "#3b5b8c")
        name = a.get("name") or aid
        name = name if len(name) <= 22 else name[:21] + "…"
        tip = " · ".join(v for v in (aid, a.get("ip"), a.get("type"), a.get("vendor")) if v)
        out.append(f'<g><rect x="{x:.0f}" y="{ny:.0f}" width="{NW}" height="{NH}" rx="6" fill="#fff" '
                   f'stroke="{stroke}" stroke-width="{2 if s else 1.3}"/>'
                   f'<text x="{x + NW / 2:.0f}" y="{ny + 18:.0f}" text-anchor="middle" font-size="12" '
                   f'fill="#1c2430">{e(name)}</text><title>{e(tip)}</title></g>')
    out.append("</svg>")
    return "".join(out)


def _consequences(payload, t):
    """Tabla de consecuencias físicas (solo si el motor produjo datos)."""
    e = html.escape
    extra = (payload["engines"].get("consequence") or {}).get("extra")
    if not extra or not extra.get("scenarios"):
        return ""
    rows = []
    for sc in extra["scenarios"]:
        pct = min(max(sc["unserved_pct"], 0), 100)
        kind = t["cq_entry"] if sc["kind"] == "entry" else t["cq_direct"]
        why = f" ({e(sc['reason'])})" if sc.get("reason") else ""
        fx = []
        if sc["collapsed"]:
            fx.append(t["cq_collapse"])
        if sc["new_overloads"]:
            fx.append(f"{t['cq_over']}: {', '.join(sc['new_overloads'][:4])}")
        if sc["voltage_violations"]:
            fx.append(f"{t['cq_volt']}: {', '.join(sc['voltage_violations'][:4])}")
        sev = sc.get("severity") or "none"
        rows.append(
            f"<tr><td><b>{e(sc['label'])}</b>{why}</td><td>{e(kind)}</td>"
            f"<td>{e(', '.join(sc['assets'][:5]))}{'…' if len(sc['assets']) > 5 else ''}</td>"
            f'<td class="num">{sc["unserved_mw"]:g} MW<div class="bar sev-{e(sev)}"><i style="width:{pct:g}%"></i></div></td>'
            f"<td>{e('; '.join(fx))}</td></tr>")
    hint = t["cq_hint"].replace("{mw}", f"{extra['base_mw']:g}")
    return (f"<h2>{e(t['cq'])}</h2><p class=\"muted\">{e(hint)}</p>"
            f"<table><tr><th>{e(t['cq_scn'])}</th><th>{e(t['cq_kind'])}</th><th>{e(t['cq_assets'])}</th>"
            f"<th>{e(t['cq_lost'])}</th><th>{e(t['cq_extra'])}</th></tr>{''.join(rows)}</table>")


def _isolation(payload, t):
    """Tablas de aislamiento y recuperación (solo si el motor produjo datos)."""
    e = html.escape
    extra = (payload["engines"].get("isolation") or {}).get("extra")
    if not extra or not extra.get("scenarios"):
        return ""
    names = {k: v["name"] for k, v in extra["functions"].items()}
    rows = []
    for sc in extra["scenarios"]:
        hit = [f"{names[k]} ({'↓' if v['status'] == 'degradada' else '✕'})"
               for k, v in sorted(sc["status"].items()) if v["status"] != "ok"]
        c = sc["counts"]
        rows.append(
            f"<tr><td><b>{e(sc['label'])}</b></td><td class=\"num\">{sc['cut_flows']}</td>"
            f"<td class=\"num\">{c['ok']}</td><td class=\"num\">{c['degradada']}</td>"
            f"<td class=\"num\">{c['perdida']}</td><td>{e(', '.join(hit[:6]))}{'…' if len(hit) > 6 else ''}</td></tr>")
    out = (f"<h2>{e(t['iso'])}</h2><p class=\"muted\">{e(t['iso_hint'])}</p>"
           f"<table><tr><th>{e(t['iso_scn'])}</th><th>{e(t['iso_cut'])}</th><th>{e(t['iso_ok'])}</th>"
           f"<th>{e(t['iso_deg'])}</th><th>{e(t['iso_lost'])}</th><th>{e(t['iso_detail'])}</th></tr>"
           f"{''.join(rows)}</table>")
    rec = []
    for r in extra.get("recovery", []):
        rto = "—" if r["rto"] is None else f"{r['rto']:g}"
        met = "—" if r["rto"] is None else (t["iso_yes"] if r["met"] else t["iso_no"])
        rec.append(f"<tr><td>{e(r['name'])}</td><td class=\"num\">{r['minutes']:g}</td>"
                   f"<td class=\"num\">{r['finish']:g}</td><td class=\"num\">{rto}</td><td>{e(met)}</td></tr>")
    if rec:
        out += (f"<h3>{e(t['iso_rec'])}</h3><table><tr><th>{e(t['iso_fn'])}</th><th>{e(t['iso_min'])}</th>"
                f"<th>{e(t['iso_fin'])}</th><th>{e(t['iso_rto'])}</th><th>{e(t['iso_met'])}</th></tr>"
                f"{''.join(rec)}</table>")
    return out


def _coverage(payload, t):
    """Ranking de huecos de cobertura (solo si hay equipos evaluados)."""
    e = html.escape
    extra = (payload["engines"].get("coverage") or {}).get("extra")
    if not extra or not extra.get("assets"):
        return ""
    s = extra["summary"]
    rows = "".join(
        f"<tr><td><b>{e(x['id'])}</b><br><span class=\"muted\">{e(x['type'])}</span></td>"
        f"<td class=\"num\">{x['priority']:g}</td><td class=\"num\">{x['coverage_pct']:g} %</td>"
        f"<td class=\"num\">{'—' if x.get('impact_mw') is None else format(x['impact_mw'], 'g')}</td>"
        f"<td>{e(', '.join(x['gaps']) or t['cov_none'])}</td></tr>"
        for x in extra["assets"][:15])
    return (f"<h2>{e(t['cov'])}</h2><p class=\"muted\">{e(t['cov_hint'])}</p>"
            f"<p><b>{s['pct']:g} %</b> {e(t['cov_sum'])} ({s['covered']}/{s['expected']}).</p>"
            f"<table><tr><th>{e(t['cov_asset'])}</th><th>{e(t['cov_prio'])}</th><th>{e(t['cov_pct'])}</th>"
            f"<th>{e(t['cov_mw'])}</th><th>{e(t['cov_gaps'])}</th></tr>{rows}</table>")


def _access(payload, t):
    """Solicitudes de acceso remoto y estado del registro de auditoría (solo si hay datos)."""
    import datetime
    e = html.escape
    extra = (payload["engines"].get("access") or {}).get("extra")
    if not extra or not extra.get("requests"):
        return ""

    def hm(ts):
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    rows = "".join(
        f"<tr><td><b>{e(r['id'])}</b></td><td>{e(r['requester'])}<br><span class=\"muted\">{e(r['org'])}</span></td>"
        f"<td>{e(r['target'])}<br><span class=\"muted\">{e(r['method'])}</span></td>"
        f"<td>{e(hm(r['start']))} – {e(hm(r['end'])[11:])}</td><td>{e(r['status'])}</td>"
        f"<td class=\"num\">{len(r['approvals'])}/{r['required']}</td></tr>"
        for r in extra["requests"][:15])
    a, s = extra["audit"], extra["summary"]
    state = t["acc_audit_ok"] if a["ok"] else t["acc_audit_bad"]
    return (f"<h2>{e(t['acc'])}</h2><p class=\"muted\">{e(t['acc_hint'])}</p>"
            f"<p><b>{s['requests']}</b> {e(t['acc_sum'])}. {e(state)}: {a['events']} {e(t['acc_events'])}, {e(t['acc_head'])} {e(a['head'][:16])}…</p>"
            f"<table><tr><th>{e(t['acc_id'])}</th><th>{e(t['acc_who'])}</th><th>{e(t['acc_target'])}</th><th>{e(t['acc_window'])}</th>"
            f"<th>{e(t['acc_status'])}</th><th>{e(t['acc_appr'])}</th></tr>{rows}</table>")


def _risk(payload, t):
    """Índice de riesgo con su explicación y el plan de reducción (solo si hay datos)."""
    e = html.escape
    x = (payload["engines"].get("risk") or {}).get("extra")
    if not x:
        return ""
    comps = "".join(f"<tr><td>{e(c['name'])}</td><td class=\"num\">{c['value']:g}</td><td class=\"num\">{c['weight']:g}</td><td class=\"num\">{c['points']:g}</td></tr>"
                    for c in x["components"])
    plan = "".join(f"<tr><td class=\"num\">{i}</td><td>{e(w['title'])}</td><td class=\"num\">{w['index_after']:g}</td></tr>" for i, w in enumerate(x["plan"], 1))
    d, c = x["trend"]["delta"], x["cost"]
    extra = (f"<p>{e(t['rk_trend'])}: {d:+g}</p>" if d is not None else "") + (f"<p>{e(t['rk_cost'])}: {c['amount']:,.0f} {e(c['currency'])} ({c['mw']:g} MW × {c['hours']:g} h)</p>" if c else "")
    return (f"<h2>{e(t['rk'])}</h2><p class=\"muted\">{e(t['rk_hint'])}</p><p><b>{x['index']:g}</b> / 100 · {e(x['level_es'])}</p>{extra}"
            f"<table><tr><th>{e(t['rk_comp'])}</th><th>{e(t['rk_val'])}</th><th>{e(t['rk_w'])}</th><th>{e(t['rk_pts'])}</th></tr>{comps}</table>"
            + (f"<h3>{e(t['rk_plan'])}</h3><table><tr><th>{e(t['rk_step'])}</th><th>{e(t['find'] if 'find' in t else 'Hallazgo')}</th><th>{e(t['rk_after'])}</th></tr>{plan}</table>" if plan else ""))


def _incidents(payload, t):
    """Incidentes correlacionados con su cadena de ataque, daño posible y pasos (solo si hay)."""
    e = html.escape
    extra = (payload["engines"].get("incidents") or {}).get("extra")
    if not extra or not extra.get("incidents"):
        return ""
    rows = ""
    for r in extra["incidents"][:15]:
        chain = " → ".join(dict.fromkeys(x["tactic_es"] for x in r["techniques"])) or "—"
        imp = r["impact"]
        mw = f"{imp['unserved_mw']:g} MW ({imp['unserved_pct']:g} %)" if imp and imp["unserved_mw"] else "—"
        steps = "".join(f"<li>{e(s['text'])}</li>" for s in r["steps"][:4])
        rows += (f"<tr><td><b>{e(r['id'])}</b><br><span class=\"muted\">{e(t['sev'][r['severity']])}</span></td>"
                 f"<td>{e(', '.join(r['actors']) or '?')} → {e(', '.join(r['targets'][:4]))}</td><td>{e(r['state_es'])}</td>"
                 f"<td class=\"num\">{r['alerts']}</td><td>{e(chain)}</td><td>{e(mw)}</td><td><ul>{steps}</ul></td></tr>")
    s = extra["summary"]
    return (f"<h2>{e(t['in'])}</h2><p class=\"muted\">{e(t['in_hint'])}</p><p><b>{s['incidents']}</b> {e(t['in_sum'])}, {s['alerts']} {e(t['in_alerts'].lower())}.</p>"
            f"<table><tr><th>{e(t['in_id'])}</th><th>{e(t['in_who'])}</th><th>{e(t['in_state'])}</th><th>{e(t['in_alerts'])}</th>"
            f"<th>{e(t['in_chain'])}</th><th>{e(t['in_mw'])}</th><th>{e(t['in_steps'])}</th></tr>{rows}</table>")


def _actions(payload, t):
    """Acciones de contención: estado, costo simulado y sugerencias (solo si hay datos)."""
    e = html.escape
    extra = (payload["engines"].get("actions") or {}).get("extra")
    if not extra or not (extra.get("actions") or extra.get("suggestions")):
        return ""
    rows = "".join(
        f"<tr><td><b>{e(r['id'])}</b><br><span class=\"muted\">{e(r['title'])}</span></td><td>{e(r['status'])}</td>"
        f"<td>{e(r['level'])}</td><td>{e(r['risk'])}</td>"
        f"<td>{len(r['lost'])} {e(t['ac_lost'])}, {len(r['degraded'])} {e(t['ac_deg'])}</td>"
        f"<td class=\"num\">{len(r['approvals'])}/{r['required']}</td></tr>" for r in extra["actions"][:15])
    sugg = "".join(
        f"<tr><td>{e(g['flow'])}<br><span class=\"muted\">{e(g['finding'])}</span></td><td>{e(g['risk'])}</td>"
        f"<td>{len(g['lost'])} {e(t['ac_lost'])}, {len(g['degraded'])} {e(t['ac_deg'])}</td><td>{e(g['level'])}</td></tr>"
        for g in extra["suggestions"][:10])
    a, s = extra["audit"], extra["summary"]
    frozen = f"<p><b>{e(t['ac_frozen'])}</b></p>" if extra["policy"]["frozen"] else ""
    state = t["acc_audit_ok"] if a["ok"] else t["acc_audit_bad"]
    out = (f"<h2>{e(t['ac'])}</h2><p class=\"muted\">{e(t['ac_hint'])}</p>{frozen}"
           f"<p><b>{s['actions']}</b> {e(t['ac_sum'])}. {e(state)}: {a['events']} {e(t['acc_events'])}, {e(t['acc_head'])} {e(a['head'][:16])}…</p>")
    if rows:
        out += (f"<table><tr><th>{e(t['ac_id'])}</th><th>{e(t['acc_status'])}</th><th>{e(t['ac_level'])}</th><th>{e(t['ac_risk'])}</th>"
                f"<th>{e(t['ac_cost'])}</th><th>{e(t['acc_appr'])}</th></tr>{rows}</table>")
    if sugg:
        out += (f"<h3>{e(t['ac_sugg'])}</h3><table><tr><th>{e(t['ac_flow'])}</th><th>{e(t['ac_risk'])}</th><th>{e(t['ac_cost'])}</th>"
                f"<th>{e(t['ac_level'])}</th></tr>{sugg}</table>")
    return out


def _physics(payload, t):
    """Tabla de invariantes físicas con sus episodios (solo si hay invariantes evaluadas)."""
    e = html.escape
    extra = (payload["engines"].get("physics") or {}).get("extra")
    if not extra or not extra.get("invariants"):
        return ""
    rows = "".join(
        f"<tr><td><b>{e(r['title'])}</b><br><span class=\"muted\">{e(r['id'])} · {e(r['type'])}</span></td>"
        f"<td>{e(t['sev'][r['severity']])}</td><td class=\"num\">{r['episodes']}</td>"
        f"<td class=\"num\">{r['samples']}</td><td class=\"num\">{r['peak']:.4g}</td></tr>"
        for r in sorted(extra["invariants"], key=lambda r: (-r["episodes"], r["id"])))
    ev = extra.get("evaluation")
    evtxt = ""
    if ev:
        ttd = f"{ev['mean_ttd_s']:.1f} s" if ev.get("mean_ttd_s") is not None else "—"
        evtxt = (f"<p><b>{e(t['phy_eval'])}:</b> {ev['detected']}/{ev['attacks']} {e(t['phy_det'])}; "
                 f"{e(t['phy_ttd'])} {e(ttd)}; {ev['false_episodes']} {e(t['phy_false'])}.</p>")
    files = ", ".join(extra.get("files", []))
    return (f"<h2>{e(t['phy'])}</h2><p class=\"muted\">{e(t['phy_hint'])} "
            f"{extra.get('rows', 0)} {e(t['phy_info'])} {e(files)}.</p>{evtxt}"
            f"<table><tr><th>{e(t['phy_inv'])}</th><th>{e(t['det_sev'])}</th><th>{e(t['phy_eps'])}</th>"
            f"<th>{e(t['phy_samples'])}</th><th>{e(t['phy_peak'])}</th></tr>{rows}</table>")


def _detection(payload, t):
    """Tabla de reglas de detección con sus alertas (solo si hay reglas aplicadas)."""
    e = html.escape
    extra = (payload["engines"].get("detection") or {}).get("extra")
    if not extra or not extra.get("rules"):
        return ""
    rows = "".join(
        f"<tr><td><b>{e(r['title'])}</b><br><span class=\"muted\">{e(r['id'])}</span></td>"
        f"<td>{e(t['sev'][r['severity']])}</td><td class=\"num\">{r['alerts']}</td>"
        f"<td class=\"num\">{r['events']}</td><td class=\"num\">{r['hosts']}</td></tr>"
        for r in sorted(extra["rules"], key=lambda r: (-r["alerts"], r["id"])))
    caps = ", ".join(extra.get("captures", []))
    return (f"<h2>{e(t['det'])}</h2><p class=\"muted\">{e(t['det_hint'])} "
            f"{extra.get('events', 0)} {e(t['det_info'])} {e(caps)}.</p>"
            f"<table><tr><th>{e(t['det_rule'])}</th><th>{e(t['det_sev'])}</th><th>{e(t['det_alerts'])}</th>"
            f"<th>{e(t['det_events'])}</th><th>{e(t['det_hosts'])}</th></tr>{rows}</table>")


def render_html(model, results, lang="es"):
    t = T.get(lang, T["es"])
    e = html.escape
    payload = results_payload(model, results)
    s = payload["summary"]

    fblocks = []
    for name, eng in payload["engines"].items():
        items = "".join(
            f'<li class="sev-{e(f["severity"])}"><b>{e(t["sev"][f["severity"]])}</b> {e(f["title"])}'
            f'<br><span>{e(f["detail"])}</span>'
            + (f'<br><span class="ref">{e(" · ".join(f["refs"]))}</span>' if f["refs"] else "") + "</li>"
            for f in eng["findings"])
        fblocks.append(f"<h3>{e(eng['title'])}</h3>" +
                       (f'<ul class="f">{items}</ul>' if items else f'<p class="muted">{e(t["none"])}</p>'))

    arows = "".join(
        f"<tr><td>{e(a.get('name') or a['id'])}</td><td>{e(a.get('ip', ''))}</td>"
        f"<td>{e(a.get('zone') or t['nozone'])}</td><td>{e(a.get('type') or a.get('role_guess') or '')}</td>"
        f"<td>{e(a.get('vendor', ''))}</td></tr>"
        for a in sorted(model.assets.values(), key=lambda a: (a.get("zone") or "~", a["id"])))
    frows = "".join(
        f"<tr><td>{e(f['src'])}</td><td>{e(f['dst'])}</td><td>{e(f.get('protocol') or '')}/{f['port']}</td>"
        f"<td>{e(' + '.join(x for x, on in ((t['decl'], f['declared']), (t['obs'], f['observed'])) if on))}"
        f"{' · ' + str(f['state_changing']) + ' ' + e(t['cmds']) if f['state_changing'] else ''}</td></tr>"
        for f in sorted(model.flows.values(), key=lambda f: f["id"]))
    name = model.meta.get("name") or ""
    return f"""<!DOCTYPE html>
<html lang="{e(lang)}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(t['title'])}</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;color:#1c2430;max-width:980px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.5rem;margin-bottom:.2rem}} h2{{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #d8dee6;padding-bottom:.3rem}}
h3{{font-size:1rem;margin:1.2rem 0 .3rem}} table{{border-collapse:collapse;width:100%;font-size:.88rem}}
th,td{{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #e6eaf0;vertical-align:top}} th{{background:#f3f5f8}}
.cards{{display:flex;gap:.8rem;flex-wrap:wrap}} .card{{background:#f3f5f8;border-radius:8px;padding:.6rem 1rem}}
.card b{{display:block;font-size:1.3rem}} .muted{{color:#6b7686;font-size:.85rem}}
ul.f{{list-style:none;padding:0}} ul.f li{{border-left:4px solid #9aa4b2;padding:.4rem .7rem;margin:.4rem 0;background:#f8f9fb}}
li.sev-high{{border-color:#e5484d!important}} li.sev-medium{{border-color:#d9822b!important}} li.sev-low{{border-color:#c9a400!important}}
ul.f span{{color:#4a5565;font-size:.88rem}} ul.f span.ref{{color:#6b7686;font-size:.8rem}}
td.num{{white-space:nowrap}} .bar{{height:6px;background:#e6eaf0;border-radius:3px;margin-top:3px;min-width:80px}}
.bar i{{display:block;height:100%;border-radius:3px;background:#9aa4b2}}
.bar.sev-high i{{background:#e5484d}} .bar.sev-medium i{{background:#d9822b}} .bar.sev-low i{{background:#c9a400}}
svg{{width:100%;height:auto;border:1px solid #e6eaf0;border-radius:8px;background:#fbfcfd}}
</style></head><body>
<h1>{e(t['title'])}</h1><p class="muted">{e(name)}</p>
<div class="cards">
<div class="card"><b>{s['zones']}</b>{e(t['zones'])}</div><div class="card"><b>{s['assets']}</b>{e(t['assets'])}</div>
<div class="card"><b>{s['flows']}</b>{e(t['flows'])}</div>
<div class="card"><b>{s['findings']['high']}</b>{e(t['sev']['high'])}</div>
<div class="card"><b>{s['findings']['medium']}</b>{e(t['sev']['medium'])}</div></div>
<h2>{e(t['findings'])}</h2>{''.join(fblocks)}
{_consequences(payload, t)}
{_isolation(payload, t)}
{_detection(payload, t)}
{_physics(payload, t)}
{_coverage(payload, t)}
{_access(payload, t)}
{_actions(payload, t)}
{_risk(payload, t)}
{_incidents(payload, t)}
<h2>{e(t['map'])}</h2><p class="muted">{e(t['hint'])}</p>{_map(model, payload, t)}
<h2>{e(t['assets_t'])}</h2><table><tr><th>{e(t['name'])}</th><th>{e(t['ip'])}</th><th>{e(t['zone'])}</th><th>{e(t['type'])}</th><th>{e(t['vendor'])}</th></tr>{arows}</table>
<h2>{e(t['flows_t'])}</h2><table><tr><th>{e(t['src'])}</th><th>{e(t['dst'])}</th><th>{e(t['proto'])}</th><th>{e(t['state'])}</th></tr>{frows}</table>
<p class="muted">{e(t['foot'])}</p></body></html>
"""


def write_outputs(model, results, out_dir, lang="es"):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(results_payload(model, results), f, indent=2, ensure_ascii=False)
        f.write("\n")
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(render_html(model, results, lang))
