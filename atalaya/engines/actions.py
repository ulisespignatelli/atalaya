"""Motor de acciones: revisa el historial del marco de acciones y sugiere qué contener, con su costo.

Sin personas, acciones ni eventos cargados no hace nada (las acciones son opcionales).
"""
from ..actions.analyze import analyze
from ..actions.store import is_empty
from . import Engine, Finding, FindingList, register

REF = "IEC 62443-3-3 SR 2.1 (autorización) y NIST SP 800-82 Rev. 3 (gestión de cambios en OT)"


@register
class Actions(Engine):
    name = "actions"
    title = "Acciones de contención: autonomía, aprobación y reversión"
    needs = ("segmentation",)

    def run(self, model, prior=None):
        out = FindingList()
        a = model.actions
        if is_empty(a):
            return out
        problems, extra = analyze(model, prior or {})
        for p in problems:
            out.append(Finding(p["id"], p["severity"], p["title"], p["detail"], assets=p["assets"], refs=[REF]))
        extra["summary"]["findings"] = len(out)
        out.extra = extra
        return out
