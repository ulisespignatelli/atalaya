"""Motor de incidentes: junta alertas sueltas en incidentes y los explica con lo que el modelo sabe.

Sin alertas ni casos cargados no hace nada.
"""
from ..incidents.analyze import analyze, severity_for
from ..incidents.store import is_empty
from . import Engine, Finding, FindingList, register

REF = "NIST SP 800-61 Rev. 3 (respuesta a incidentes) / MITRE ATT&CK for ICS"


@register
class Incidents(Engine):
    name = "incidents"
    title = "Incidentes: qué pasó, a quién alcanzó y qué hacer"
    needs = ("consequence", "isolation", "segmentation", "access", "actions", "coverage", "drift")

    def run(self, model, prior=None):
        out = FindingList()
        if not model.detections["alerts"] and is_empty(model.incidents):
            return out
        problems, extra = analyze(model, prior or {})
        for r in extra["incidents"]:
            tactics = " → ".join(dict.fromkeys(t["tactic_es"] for t in r["techniques"])) or "sin técnica asociada"
            imp = r["impact"]
            imp_txt = f" Daño posible: {imp['unserved_mw']:g} MW ({imp['unserved_pct']:g} %) {imp['basis']}." if imp and imp["unserved_mw"] else ""
            out.append(Finding(
                f"inc:{r['id']}", severity_for(r), f"Incidente {r['id']}: {', '.join(r['actors']) or 'origen desconocido'} contra {', '.join(r['targets'][:3])}",
                f"{r['alerts']} alerta(s) ({r['events']} evento(s)) agrupadas en un incidente. Cadena de ataque: {tactics}. Estado: {r['state_es']}.{imp_txt}",
                assets=r["actors"] + r["targets"], refs=[REF]))
        for p in problems:
            out.append(Finding(p["id"], p["severity"], p["title"], p["detail"], assets=p["assets"], refs=[REF]))
        extra["summary"]["findings"] = len(out)
        out.extra = extra
        return out
