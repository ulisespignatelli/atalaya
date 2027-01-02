"""Motor de acceso remoto: convierte el análisis del broker en hallazgos y datos para el informe.

Sin personas, solicitudes ni eventos cargados no hace nada (el acceso remoto es opcional).
"""
from ..access import analyze
from ..access.store import is_empty
from . import Engine, Finding, FindingList, register

REF = "IEC 62443-3-3 SR 1.13 y SR 2.1 (acceso por redes no confiables y autorización) / MITRE ATT&CK for ICS T0822"


@register
class Access(Engine):
    name = "access"
    title = "Acceso remoto: quién entra, adónde y con qué aprobación"

    def run(self, model):
        out = FindingList()
        ra = model.remote_access
        if is_empty(ra):
            return out
        problems, extra = analyze(model)
        for p in problems:
            out.append(Finding(p["id"], p["severity"], p["title"], p["detail"], assets=p["assets"], refs=[REF]))
        extra["summary"]["findings"] = len(out)
        out.extra = extra
        return out
