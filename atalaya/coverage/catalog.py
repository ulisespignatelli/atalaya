"""Catálogo de técnicas contra las que se mide la cobertura (MITRE ATT&CK for ICS).

Es una lista corta y deliberada de lo que un defensor de una red de distribución eléctrica tiene
que poder ver. Cada técnica dice qué tipos de equipo la sufren, cuánto pesa y con qué tipo de
detector se cubre mejor. Es un modelo simplificado, no la matriz completa.
"""
import re

TECHNIQUES = {
    "T0855": {"name": "Unauthorized Command Message", "es": "Orden no autorizada", "weight": 3,
              "kinds": ("controller", "gateway"), "via": "network"},
    "T0843": {"name": "Program Download", "es": "Descarga de programa", "weight": 3,
              "kinds": ("controller",), "via": "network"},
    "T0816": {"name": "Device Restart/Shutdown", "es": "Reinicio o parada del equipo", "weight": 3,
              "kinds": ("controller",), "via": "network"},
    "T0836": {"name": "Modify Parameter", "es": "Modificación de parámetros", "weight": 2,
              "kinds": ("controller",), "via": "network"},
    "T0831": {"name": "Manipulation of Control", "es": "Manipulación del control", "weight": 2,
              "kinds": ("controller",), "via": "physical"},
    "T0856": {"name": "Spoof Reporting Message", "es": "Falsificación de lecturas", "weight": 2,
              "kinds": ("controller", "gateway"), "via": "physical"},
    "T0832": {"name": "Manipulation of View", "es": "Manipulación de la vista del operador", "weight": 2,
              "kinds": ("controller",), "via": "physical"},
    "T0883": {"name": "Internet Accessible Device", "es": "Equipo accesible desde internet", "weight": 2,
              "kinds": ("controller", "gateway", "supervisory", "engineering"), "via": "network",
              "role": "endpoint"},
    "T0846": {"name": "Remote System Discovery", "es": "Reconocimiento de equipos", "weight": 1,
              "kinds": ("controller", "gateway", "supervisory", "engineering"), "via": "network"},
}
ALIASES = {"T0888": "T0846"}  # Remote System Information Discovery cuenta como reconocimiento
TOTAL_WEIGHT = sum(t["weight"] for t in TECHNIQUES.values())
_TID = re.compile(r"\bT0\d{3}\b")

_KIND_WORDS = (
    ("engineering", ("ingenier", "engineering")),
    ("gateway", ("pasarela", "gateway")),
    ("supervisory", ("hmi", "scada")),
    ("controller", ("plc", "rtu", "ied", "controlador", "relé", "rele", "protección")),
)


def kind_of(asset_type):
    """Clase de equipo según su tipo declarado. 'other' = no se evalúa (IT, desconocidos)."""
    t = (asset_type or "").lower()
    for kind, words in _KIND_WORDS:
        if any(w in t for w in words):
            return kind
    return "other"


def techniques_in(refs):
    """IDs de técnicas citados en un texto de referencia ('... T0855 (Unauthorized ...)')."""
    found = []
    for r in refs:
        for tid in _TID.findall(r):
            tid = ALIASES.get(tid, tid)
            if tid in TECHNIQUES and tid not in found:
                found.append(tid)
    return found
