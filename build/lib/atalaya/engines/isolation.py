"""Motor de aislamiento y recuperación.

Responde dos preguntas que se hacen *antes* del incidente:

1. Si hay que cortar la planta de IT, de terceros o de internet (o aislar una zona o un equipo
   sospechoso), ¿qué funciones siguen andando, cuáles quedan degradadas y cuáles se pierden?
2. Si algo cae, ¿en qué orden se recupera, cuánto tarda y se llega al tiempo objetivo (RTO)?

La primera la pide el planteo de operar aislado (CISA CI Fortify): una planta que no puede
funcionar sin IT no puede aislarse cuando más hace falta. Las dependencias salen de las
funciones declaradas en el modelo (`functions`); sin funciones, el motor no hace nada.
"""
from collections import Counter

from .. import functions as fn
from ..model import is_public
from . import Engine, Finding, FindingList, register
from .consequence import _entry_reason

REF_FORTIFY = "CISA CI Fortify (operar aislado de IT y terceros)"
REF_BOUNDARY = "IEC 62443-3-3 SR 5.2 (protección del límite de zona)"
REF_CONTINUITY = "NIST SP 800-82 Rev. 3 (continuidad y recuperación)"
NAMES = {fn.OK: "sigue", fn.DEGRADED: "degradada", fn.LOST: "perdida"}


def outside_group(model):
    """Activos que no son planta: IT y terceros (nivel 4 o más), sin zona o con IP pública."""
    group = set()
    for aid, a in model.assets.items():
        zid = model.zone_of(aid)
        rank = model.zone_rank(zid) if zid else None
        if not zid or (rank is not None and rank >= 4) or (a.get("ip") and is_public(a["ip"])):
            group.add(aid)
    return group


def _sev(status, criticality):
    if status == fn.LOST:
        return "high" if criticality == "high" else "medium"
    return "medium" if criticality == "high" else "low"


def _row(sid, kind, label, scenario, model):
    status = fn.evaluate(model, scenario)
    counts = Counter(v["status"] for v in status.values())
    return {"id": sid, "kind": kind, "label": label, "status": status,
            "cut_flows": len(scenario.cut_flows(model)),
            "counts": {k: counts.get(k, 0) for k in (fn.OK, fn.DEGRADED, fn.LOST)}}


@register
class Isolation(Engine):
    name = "isolation"
    title = "Aislamiento y recuperación: qué sigue andando"

    def run(self, model):
        out = FindingList()
        if not model.functions:
            return out
        flow_keys = {f"{f['src']}>{f['dst']}:{f['port']}" for f in model.flows.values()}
        problems = fn.check_functions(model.functions, set(model.assets), flow_keys)
        if problems:
            out.append(Finding("iso:config", "medium", "Las funciones están mal definidas",
                               "No se evaluó el aislamiento: " + "; ".join(problems[:4]) + ".",
                               refs=[REF_CONTINUITY]))
            return out

        rows = []
        outside = outside_group(model)
        if outside:
            sc = fn.Scenario("Aislar IT, terceros y exterior", isolate_assets=outside)
            island = _row("island", "island", sc.label, sc, model)
            rows.append(island)
            self._island_findings(model, island, out)
        for zid in sorted(model.zones):
            if any(a.get("zone") == zid for a in model.assets.values()):
                sc = fn.Scenario(f"Aislar la zona {zid}", zones=[zid])
                rows.append(_row(f"zone:{zid}", "zone", sc.label, sc, model))
        proc = model.process if isinstance(model.process, dict) else {}
        explicit = set(proc.get("entries", []))
        has_decl = any(not s.startswith(("captura:", "otscope:")) for a in model.assets.values()
                       for s in a.get("sources", []))
        for aid in sorted(model.assets):
            reason = _entry_reason(model, aid, has_decl, explicit)
            if reason:
                sc = fn.Scenario(f"Contener {aid}", isolate_assets=[aid])
                row = _row(f"contain:{aid}", "contain", sc.label, sc, model)
                row["reason"] = reason
                rows.append(row)

        plan = self._recovery(model, out)
        out.extra = {"kind": "isolation",
                     "functions": {k: {"name": f["name"], "criticality": f["criticality"]}
                                   for k, f in model.functions.items()},
                     "scenarios": rows, "recovery": plan["rows"], "cycle": plan["cycle"]}
        return out

    @staticmethod
    def _island_findings(model, island, out):
        for fid in sorted(island["status"]):
            st = island["status"][fid]
            if st["status"] == fn.OK:
                continue
            f = model.functions[fid]
            word = "se pierde" if st["status"] == fn.LOST else "queda degradada"
            hint = (f" Plan de respaldo: {f['fallback_note']}" if f["fallback_note"] and f["manual_fallback"]
                    else "" if f["manual_fallback"] else " No tiene operación manual declarada.")
            out.append(Finding(
                f"iso:island:{fid}", _sev(st["status"], f["criticality"]),
                "La planta no puede operar aislada de IT y terceros",
                f"Si se aísla la planta de IT, terceros y exterior, la función {f['name']} {word}: "
                f"{'; '.join(st['reasons'])}.{hint}",
                assets=[a for a in f["requires"]["assets"]],
                flows=[k for k in f["requires"]["flows"] if any(k in r for r in st["reasons"])],
                refs=[REF_FORTIFY, REF_BOUNDARY]))

    @staticmethod
    def _recovery(model, out):
        plan = fn.recovery(model.functions)
        rows = []
        for fid in plan["order"]:
            f = model.functions[fid]
            fin = plan["finish"][fid]
            rto = f["rto_minutes"]
            met = rto is None or fin <= rto
            rows.append({"id": fid, "name": f["name"], "minutes": f["recovery_minutes"], "finish": fin,
                         "rto": rto, "met": met, "chain": plan["chains"][fid]})
            if not met:
                chain = " → ".join(plan["chains"][fid])
                out.append(Finding(
                    f"iso:rto:{fid}", "high" if f["criticality"] == "high" else "medium",
                    "El tiempo objetivo de recuperación no se alcanza",
                    f"{f['name']} tiene un RTO de {rto:g} min, pero la ruta de recuperación "
                    f"({chain}) lleva {fin:g} min aun recuperando en paralelo lo que no depende entre sí.",
                    assets=f["requires"]["assets"], refs=[REF_CONTINUITY]))
        if plan["cycle"]:
            out.append(Finding(
                "iso:cycle", "high", "Dependencias circulares: no hay por dónde empezar a recuperar",
                "Estas funciones dependen unas de otras en círculo, o de alguna que lo hace: "
                f"{', '.join(plan['cycle'])}. Hay que romper el ciclo (por ejemplo con un arranque "
                "manual) para poder recuperar.", refs=[REF_CONTINUITY]))
        return {"rows": rows, "cycle": plan["cycle"]}
