"""Niveles del modelo Purdue: inferencia desde el tipo de equipo y rango de una zona."""
import re

# Orden importa: se evalúa de arriba hacia abajo y gana la primera coincidencia.
_TYPE_LEVELS = [
    (5.0, ["nube", "cloud", "integrador", "proveedor", "vendor", "tercero"]),
    (3.5, ["pasarela", "gateway", "salto", "jump", "acceso remoto", "dmz"]),
    (4.0, ["erp", "oficina", "office", "corporativo", "enterprise"]),
    (2.0, ["hmi", "scada", "ingeniería", "ingenieria", "engineering", "eng",
           "ews", "workstation", "concentrador"]),
    (3.0, ["historian", "historiador"]),
    (1.0, ["plc", "rtu", "ied", "sis", "controlador", "controller",
           "terminal remota", "relay", "relé"]),
    (0.0, ["inversor", "inverter", "medidor", "meter", "sensor", "actuador",
           "actuator", "variador", "drive"]),
]


def infer_level(type_text):
    """Nivel Purdue estimado a partir del tipo de equipo, o None."""
    t = (type_text or "").strip().lower()
    if not t:
        return None
    tokens = set(re.findall(r"[a-záéíóúñ0-9]+", t))
    for level, words in _TYPE_LEVELS:
        for w in words:
            if (w in t) if " " in w else (w in tokens):
                return level
    return None


def rank(text):
    """Rango numérico de una zona a partir de su texto Purdue.

    'Nivel 4' -> 4, 'Niveles 1-2' -> 2, 'Nivel 3.5' -> 3.5, 'Terceros' -> 5.
    Para rangos usa el nivel más alto. Devuelve None si no se puede deducir.
    """
    t = (text or "").lower()
    if not t:
        return None
    if any(w in t for w in ("tercero", "third", "externo", "external")):
        return 5.0
    nums = re.findall(r"\d+(?:\.\d+)?", t)
    return max(float(n) for n in nums) if nums else None


def level_text(level):
    return f"Nivel {level:g}"
