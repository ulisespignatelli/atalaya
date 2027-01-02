"""Motor de riesgo: calcula el índice OT explicable a partir de lo que dicen los demás motores.

El índice no es un defecto: solo genera hallazgos cuando empeora respecto de la última foto guardada o cuando el
eslabón más débil lo sube por sí solo. Todo el detalle va en `extra` para el informe, la API y el frontend.
"""
from ..risk.score import build
from . import Engine, Finding, FindingList, register

REF = "IEC 62443-3-2 (evaluación de riesgo) / NIST SP 800-30"
WORSE_BY = 10.0


@register
class Risk(Engine):
    name = "risk"
    title = "Riesgo: índice OT explicable"
    needs = ("segmentation", "drift", "consequence", "coverage", "access", "actions", "incidents", "physics")

    def run(self, model, prior=None):
        out = FindingList()
        if not model.assets:
            return out
        info = build(model, prior or {})
        d = info["trend"]["delta"]
        if d is not None and d >= WORSE_BY:
            out.append(Finding("risk:worsened", "medium", f"El riesgo OT subió {d:g} puntos desde la última foto",
                               f"El índice pasó de {info['trend']['previous']:g} a {info['index']:g} ({info['level_es']}). "
                               f"Mayor componente: {info['weakest_link']['name']}.", refs=[REF]))
        info["summary"] = {"index": info["index"], "level": info["level"], "snapshots": len(model.risk["snapshots"]),
                           "findings": len(out)}
        out.extra = {"kind": "risk", **info}
        return out
