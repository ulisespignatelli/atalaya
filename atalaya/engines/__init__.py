"""Motores de Atalaya.

Un motor lee el modelo de planta y devuelve hallazgos. Para agregar uno: heredar de
`Engine`, definir `name`, `title` y `run(model)`, y decorarlo con `@register`.
"""
from dataclasses import dataclass, field

SEVERITIES = ("high", "medium", "low", "info")
REGISTRY = {}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    assets: list = field(default_factory=list)
    flows: list = field(default_factory=list)   # claves "origen>destino:puerto"
    refs: list = field(default_factory=list)

    def to_dict(self):
        return {"id": self.id, "severity": self.severity, "title": self.title,
                "detail": self.detail, "assets": sorted(set(self.assets)),
                "flows": sorted(set(self.flows)), "refs": self.refs}


class FindingList(list):
    """Lista de hallazgos que puede llevar datos extra (por ejemplo tablas para el informe)."""
    extra = None


class Engine:
    name = ""
    title = ""

    def run(self, model):
        raise NotImplementedError


def register(cls):
    REGISTRY[cls.name] = cls
    return cls


def flow_key(f):
    return f"{f['src']}>{f['dst']}:{f['port']}"


def run_engines(model, names=None):
    """Ejecuta los motores pedidos (o todos) y devuelve {motor: [Finding]}."""
    selected = names or list(REGISTRY)
    unknown = [n for n in selected if n not in REGISTRY]
    if unknown:
        raise KeyError(f"motor desconocido: {', '.join(unknown)} (disponibles: {', '.join(REGISTRY)})")
    out = {}
    for n in selected:
        found = REGISTRY[n]().run(model)
        found.sort(key=lambda x: (SEVERITIES.index(x.severity), x.id))
        out[n] = found
    return out


from . import consequence, detection, drift, isolation, physics, segmentation  # noqa: E402,F401  (registran los motores)
