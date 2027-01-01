"""Motor de proceso físico: convierte los episodios de violación de invariantes en hallazgos.

Los episodios salen de `atalaya physics detect` y quedan en el modelo. Cada invariante que se
violó es un hallazgo, ligado al equipo que informa esa señal. Sin episodios guardados, no hace nada.
"""
import datetime

from . import Engine, Finding, FindingList, register

REF = "MITRE ATT&CK for ICS (manipulación de la vista y del control del proceso)"
EPOCH_MIN = 1e8  # por debajo de esto el tiempo es relativo (segundos desde el inicio de la serie)


def _when(ts):
    if ts >= EPOCH_MIN:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    h, rem = divmod(int(ts), 3600)
    return f"t+{h:d}:{rem // 60:02d}:{rem % 60:02d}"


@register
class Physics(Engine):
    name = "physics"
    title = "Proceso físico: invariantes sobre las señales"

    def run(self, model):
        ph = model.physical
        out = FindingList()
        if not ph["invariants"]:
            return out
        meta = {i["id"]: i for i in ph["invariants"]}
        groups = {}
        for a in ph["alerts"]:
            groups.setdefault(a["invariant"], []).append(a)
        for iid, alerts in sorted(groups.items()):
            m = meta[iid]
            first = min(alerts, key=lambda a: a["start"])
            peak = max(a["peak"] for a in alerts)
            samples = sum(a["samples"] for a in alerts)
            detail = (f"{m['title']}: {len(alerts)} episodio(s), {samples} muestra(s) fuera de lo esperado. "
                      f"El primero empezó en {_when(first['start'])} y duró hasta {_when(first['end'])}. "
                      f"Desvío máximo: {peak:.4g}. Señales: {', '.join(m['signals'])}.")
            if m["description"]:
                detail += " " + m["description"]
            asset = m["asset"]
            out.append(Finding(f"phy:{iid}", m["severity"], "Invariante violada: " + m["title"], detail,
                               assets=[asset] if asset in model.assets else [], refs=list(m["refs"]) or [REF]))
        lost = sum(ph["suppressed"].values())
        if lost:
            out.append(Finding("phy:suppressed", "info", "Episodios omitidos por límite",
                               f"Se omitieron {lost} episodio(s) por el tope por invariante o total.", refs=[REF]))
        per = {}
        for a in ph["alerts"]:
            r = per.setdefault(a["invariant"], {"episodes": 0, "samples": 0, "peak": 0.0})
            r["episodes"] += 1
            r["samples"] += a["samples"]
            r["peak"] = max(r["peak"], a["peak"])
        out.extra = {"kind": "physics", "rows": ph["rows"], "files": ph["files"],
                     "total_alerts": len(ph["alerts"]), "suppressed": lost, "evaluation": ph["evaluation"],
                     "invariants": [{"id": i["id"], "title": i["title"], "severity": i["severity"],
                                     "asset": i["asset"], "type": i["type"], "signals": i["signals"],
                                     "description": i["description"],
                                     "episodes": per.get(i["id"], {}).get("episodes", 0),
                                     "samples": per.get(i["id"], {}).get("samples", 0),
                                     "peak": per.get(i["id"], {}).get("peak", 0.0)}
                                    for i in ph["invariants"]]}
        return out
