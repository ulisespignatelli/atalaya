"""Motor de detección: convierte las alertas de las reglas en hallazgos del modelo.

Las reglas se ejecutan con `atalaya detect` contra capturas y dejan sus alertas en el modelo.
Este motor las agrupa por regla y por origen para que un mismo equipo no genere cien hallazgos.
Sin alertas guardadas, no hace nada.
"""
from . import Engine, Finding, FindingList, register

REF = "MITRE ATT&CK for ICS (técnicas de detección en red)"


def _fmt_ts(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%H:%M:%S")


@register
class Detection(Engine):
    name = "detection"
    title = "Detección: reglas sobre el tráfico"

    def run(self, model):
        det = model.detections
        out = FindingList()
        if not det["rules"]:
            return out
        meta = {r["id"]: r for r in det["rules"]}
        groups = {}
        for a in det["alerts"]:
            groups.setdefault((a["rule"], a["src_ip"]), []).append(a)

        for (rid, src_ip), alerts in sorted(groups.items()):
            r = meta[rid]
            events = sum(a["count"] for a in alerts)
            dsts = sorted({(a["dst"] or a["dst_ip"]) + f" {a['protocol']}/{a['port']}" for a in alerts})
            fns = sorted({a["function"] for a in alerts if a["function"]})
            src = alerts[0]["src"] or src_ip
            shown = ", ".join(dsts[:4]) + ("…" if len(dsts) > 4 else "")
            fn_txt = f" Función: {', '.join(fns[:4])}." if fns else ""
            t0, t1 = min(a["ts"] for a in alerts), max(a["last_ts"] for a in alerts)
            when = f"A las {_fmt_ts(t0)}" if _fmt_ts(t0) == _fmt_ts(t1) else f"Entre {_fmt_ts(t0)} y {_fmt_ts(t1)}"
            detail = (f"{src} ({src_ip}) disparó la regla {rid}: {events} evento(s) hacia {shown}.{fn_txt} "
                      f"{when} UTC en {alerts[0]['capture']}.")
            assets = [x for a in alerts for x in (a["src"], a["dst"]) if x and x in model.assets]
            flows = sorted({f"{a['src']}>{a['dst']}:{a['port']}" for a in alerts if a["src"] and a["dst"]})
            out.append(Finding(f"det:{rid}:{src_ip}", r["severity"], r["title"], detail,
                               assets=assets, flows=flows, refs=list(r["refs"]) or [REF]))

        lost = sum(det["suppressed"].values())
        if lost:
            out.append(Finding("det:suppressed", "info", "Alertas omitidas por límite",
                               f"Se omitieron {lost} alerta(s) por el tope de alertas por regla o de grupos. "
                               "Hay mucho más tráfico que dispara las reglas que lo que se muestra.",
                               refs=[REF]))
        per_rule = {}
        for a in det["alerts"]:
            row = per_rule.setdefault(a["rule"], {"alerts": 0, "events": 0, "hosts": set()})
            row["alerts"] += 1
            row["events"] += a["count"]
            row["hosts"].add(a["src_ip"])
        out.extra = {"kind": "detection", "events": det["events"], "captures": det["captures"],
                     "total_alerts": len(det["alerts"]), "suppressed": lost,
                     "rules": [{"id": r["id"], "title": r["title"], "severity": r["severity"],
                                "description": r["description"],
                                "alerts": per_rule.get(r["id"], {}).get("alerts", 0),
                                "events": per_rule.get(r["id"], {}).get("events", 0),
                                "hosts": len(per_rule.get(r["id"], {}).get("hosts", ()))}
                               for r in det["rules"]]}
        return out
