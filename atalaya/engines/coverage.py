"""Motor de cobertura: convierte el análisis de cobertura en hallazgos y datos para el informe.

Un hueco de cobertura no es un incidente: dice que, si pasara algo, no hay detección que lo vea.
Por eso nunca sube de "low" y solo los de prioridad alta son hallazgos; el ranking completo vive en `extra`.
"""
from ..coverage import TECHNIQUES, analyze, suggestion
from . import Engine, Finding, FindingList, register

REF = "IEC 62443-2-1 (programa de gestión de seguridad) / MITRE ATT&CK for ICS"
LOW_FROM = 25.0
MAX_SUGGESTIONS = 200


@register
class Coverage(Engine):
    name = "coverage"
    title = "Cobertura: qué daño posible no tiene detección"
    needs = ("consequence",)

    def run(self, model, prior=None):
        out = FindingList()
        cons = getattr(prior.get("consequence"), "extra", None) if prior else None
        res = analyze(model, cons)
        if not res["assets"]:
            return out
        made = 0
        for x in res["assets"]:
            x["suggestions"] = []
            for t in x["gaps"]:
                if made >= MAX_SUGGESTIONS:
                    break
                s = suggestion(model, x["id"], t)
                x["suggestions"].append({"technique": t, **s})
                made += 1
            if not x["gaps"] or x["priority"] < LOW_FROM:
                continue  # los huecos de poca prioridad quedan en el ranking (extra), no como hallazgos
            names = ", ".join(f"{t} ({TECHNIQUES[t]['es'].lower()})" for t in x["gaps"][:5])
            more = f" y {len(x['gaps']) - 5} más" if len(x["gaps"]) > 5 else ""
            mw = f" Perder su control dejaría sin servicio hasta {x['impact_mw']} MW." if x.get("impact_mw") else ""
            exp = f" Es alcanzable desde {', '.join(x['exposed_from'])}." if x["exposed"] and x["exposed_from"] else ""
            blind = " No hay tráfico observado de este equipo: una regla de red no lo puede ver." if not x["observed"] else ""
            out.append(Finding(
                f"cov:{x['id']}", "low",
                f"Sin detección para {len(x['gaps'])} técnica(s) en {x['id']}",
                f"{x['id']} ({x['type']}, cobertura {x['coverage_pct']} %, prioridad {x['priority']}): sin detector para {names}{more}.{mw}{exp}{blind}",
                assets=[x["id"]], refs=[REF]))
        s = res["summary"]
        out.extra = {"kind": "coverage", **res, "techniques": {
            t: {"name": d["name"], "es": d["es"], "weight": d["weight"], "via": d["via"]} for t, d in TECHNIQUES.items()}}
        out.extra["summary"]["findings"] = len(out)
        return out
