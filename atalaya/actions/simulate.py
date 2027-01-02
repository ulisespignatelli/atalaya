"""Simulación previa: cuánto cuesta una acción antes de hacerla.

El costo se mide sobre las funciones de la planta declaradas en el modelo (`functions`), con el mismo
cálculo que el motor de aislamiento: qué función se pierde, cuál queda degradada (sigue con operación
manual) y cuál sigue. Sin funciones declaradas no se puede medir, y el riesgo queda como `unknown`, que
el marco trata como alto: lo que no se puede medir no se automatiza.
"""
from .. import functions as fn
from .store import ActionError

RANK = {"low": 0, "medium": 1, "high": 2, "unknown": 3}


def flow_key(f):
    return f"{f['src']}>{f['dst']}:{f['port']}"  # igual que engines.flow_key (acá se evita importar los motores)


class _FlowCut(fn.Scenario):
    """Escenario de un solo flujo cortado (no aísla ningún equipo)."""

    def __init__(self, label, key):
        super().__init__(label)
        self.key = key

    def cut_flows(self, model):
        return {self.key} if any(flow_key(f) == self.key for f in model.flows.values()) else set()


def _risk(model, status):
    """Riesgo de una acción según lo que deja de funcionar."""
    lost = [f for f, v in status.items() if v["status"] == fn.LOST]
    degraded = [f for f, v in status.items() if v["status"] == fn.DEGRADED]
    crit = lambda ids: any(model.functions[i]["criticality"] == "high" for i in ids)  # noqa: E731
    if crit(lost):
        return "high"
    if lost or crit(degraded):
        return "medium"
    return "low"


def scenario(model, typ, params):
    """Arma el escenario de la acción o lanza ActionError si lo pedido no existe."""
    if typ == "isolate":
        from ..runbook import build_scenario  # diferido: runbook importa los motores, que importan este paquete
        try:
            return build_scenario(model, zones=params["zones"], assets=params["assets"], outside=params["outside"])
        except ValueError as exc:
            raise ActionError(str(exc)) from None
    if typ == "block_flow":
        key = params["flow"]
        if not any(flow_key(f) == key for f in model.flows.values()):
            raise ActionError(f"no existe el flujo {key[:80]} en el modelo (formato origen>destino:puerto)")
        return _FlowCut(f"Bloquear el flujo {key}", key)
    raise ActionError("este tipo de acción no se simula")


def zones_of(model, typ, params):
    """Zonas que toca la acción (para decidir el nivel de autonomía y si es crítica)."""
    z = set()
    if typ == "isolate":
        z |= set(params["zones"]) | {model.zone_of(a) for a in params["assets"]}
        if params["outside"]:
            z |= {"<exterior>"}
    elif typ == "block_flow":
        for f in model.flows.values():
            if flow_key(f) == params["flow"]:
                z |= {model.zone_of(f["src"]), model.zone_of(f["dst"])}
    elif typ == "revoke_access":
        for r in model.remote_access["requests"]:
            if r["id"] == params["request"]:
                z.add(model.zone_of(r["target"]))
    return sorted(x for x in z if x)


def simulate(model, typ, params):
    """Devuelve {lost, degraded, cut_flows, risk, measured}."""
    if typ == "revoke_access":
        req = next((r for r in model.remote_access["requests"] if r["id"] == params["request"]), None)
        if req is None:
            raise ActionError(f"no existe la solicitud de acceso {params['request'][:40]}")
        if req["status"] in ("denied", "expired", "revoked", "completed"):
            raise ActionError(f"la solicitud {req['id']} ya terminó: no hay nada que revocar")
        return {"lost": [], "degraded": [], "cut_flows": [], "risk": "low", "measured": True}
    sc = scenario(model, typ, params)
    cut = sorted(sc.cut_flows(model))[:500]
    if not model.functions:
        return {"lost": [], "degraded": [], "cut_flows": cut, "risk": "unknown", "measured": False}
    status = fn.evaluate(model, sc)
    return {"lost": sorted(f for f, v in status.items() if v["status"] == fn.LOST),
            "degraded": sorted(f for f, v in status.items() if v["status"] == fn.DEGRADED),
            "cut_flows": cut, "risk": _risk(model, status), "measured": True}


def worse(new, old):
    """¿La simulación actual es peor que la que vieron quienes aprobaron?"""
    if RANK[new["risk"]] > RANK[old["risk"]]:
        return True
    return bool(set(new["lost"]) - set(old["lost"])) or bool(set(new["cut_flows"]) - set(old["cut_flows"]))
