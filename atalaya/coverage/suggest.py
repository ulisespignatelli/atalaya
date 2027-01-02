"""Sugerencias para cerrar huecos: texto y, cuando se puede, un esqueleto de regla ya válido.

Un esqueleto NO es una regla lista: no trae pruebas contra capturas, y `atalaya rules test` la
rechaza hasta que se las agregues. Se genera para que el punto de partida ya pase `rules validate`.
"""
import re

from ..detect.rules import RuleError, parse_rule
from .catalog import TECHNIQUES

_ID = re.compile(r"[^a-z0-9]+")
OT_PROTOCOLS = ("modbus", "s7comm", "dnp3", "enip", "iec104", "opcua")


def _rid(aid, tid):
    return (_ID.sub("-", f"cover-{aid}-{tid}".lower()).strip("-"))[:64]


def _speaks(model, aid):
    return sorted({f["protocol"] for f in model.flows.values() if f["dst"] == aid and f["protocol"] in OT_PROTOCOLS})


def _legit_sources(model, aid):
    return sorted({f["src"] for f in model.flows.values() if f["dst"] == aid and f.get("declared")})


def suggestion(model, aid, tid):
    """{'text': ..., 'rule': {...} | None} para cubrir la técnica `tid` en el equipo `aid`."""
    tech = TECHNIQUES[tid]
    protos = _speaks(model, aid)
    legit = _legit_sources(model, aid)
    ref = f"MITRE ATT&CK for ICS {tid} ({tech['name']})"
    base = {"schema": "atalaya.rule/1", "id": _rid(aid, tid), "refs": [ref],
            "description": "Esqueleto generado por Atalaya. Agregá pruebas contra capturas antes de usarlo."}
    dst = {"asset": [aid]}
    rule = None
    if tech["via"] == "physical":
        return {"text": f"Definir invariantes físicas sobre las señales que informa {aid} "
                        f"(por ejemplo `atalaya physics learn datos-normales.csv --asset {aid}`) que cubran {tech['es'].lower()}.",
                "rule": None}
    if not protos and tid != "T0883":
        return {"text": f"No hay tráfico OT conocido hacia {aid}: primero importá una captura o declará sus flujos.", "rule": None}
    src_norm = {"not_asset": legit} if legit else {"unknown": True}
    if tid == "T0855":
        text = f"Alertar órdenes que cambian estado hacia {aid} ({', '.join(protos)}) desde orígenes que no figuran en sus flujos declarados."
        rule = {**base, "title": f"Orden no autorizada hacia {aid}", "severity": "high",
                "match": {"protocol": protos, "state_changing": True, "dst": dst, "src": src_norm}}
    elif tid in ("T0843", "T0816"):
        text = f"Alertar funciones críticas (descarga de programa, reinicio, parada) hacia {aid} desde orígenes no declarados."
        rule = {**base, "title": f"Función crítica hacia {aid}", "severity": "high",
                "match": {"critical": True, "dst": dst, "src": src_norm}}
    elif tid == "T0836":
        text = f"Alertar ráfagas de escrituras hacia {aid} (5 en 10 s)."
        rule = {**base, "title": f"Ráfaga de escrituras hacia {aid}", "severity": "medium",
                "match": {"protocol": protos, "state_changing": True, "dst": dst},
                "threshold": {"count": 5, "window_s": 10, "group_by": ["src", "dst"]}}
    elif tid == "T0846":
        text = f"Alertar sondeos de conexión hacia {aid} (3 intentos en 10 s desde un mismo origen)."
        rule = {**base, "title": f"Sondeo de {aid}", "severity": "medium",
                "match": {"event": "connect", **({"protocol": protos} if protos else {}), "dst": dst},
                "threshold": {"count": 3, "window_s": 10, "group_by": ["src"]}}
    elif tid == "T0883":
        text = f"Alertar tráfico entre {aid} y direcciones públicas."
        rule = {**base, "title": f"Tráfico de {aid} con internet", "severity": "high",
                "match": {"any_of": [{"dst": {"asset": [aid]}, "src": {"public": True}},
                                     {"src": {"asset": [aid]}, "dst": {"public": True}}]}}
    else:
        text = f"Escribir una regla para {tech['es'].lower()} en {aid}."
    if rule is not None:
        try:
            parse_rule(rule)
        except RuleError:
            rule = None
    return {"text": text, "rule": rule}
