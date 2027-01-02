"""Análisis de cobertura: qué daño posible no tiene ninguna detección que lo vigile.

Cruza cuatro cosas que el modelo ya sabe:
  - qué técnicas de ataque sufre cada tipo de equipo (catálogo),
  - qué detectores existen (reglas de red de la etapa 4, invariantes físicas de la etapa 5),
  - si hay tráfico observado de ese equipo (sin tráfico, una regla de red no puede verlo),
  - cuánto daño causaría perder el control de ese equipo y si hay un camino desde un punto expuesto.

El resultado es una ESTIMACIÓN: una regla "cubre" un equipo si podría dispararse con el tráfico
que el modelo conoce de ese equipo; no prueba que vaya a dispararse en una intrusión real.
"""
from collections import defaultdict

from .. import grid
from ..model import is_public
from .catalog import TECHNIQUES, TOTAL_WEIGHT, kind_of, techniques_in

FALLBACK_IMPACT = {"controller": 0.5, "gateway": 0.4, "supervisory": 0.3, "engineering": 0.3}
MIN_IMPACT = 0.1


def _cq():
    """El motor de consecuencias se importa al usarlo: importarlo arriba crea un ciclo con `engines`."""
    from ..engines import consequence
    return consequence


def _selector_ok(dst, asset, zone, declared):
    """¿El extremo `asset` cumple el selector de destino de una regla?"""
    if not dst:
        return True
    if "assets" in dst and asset["id"] not in dst["assets"]:
        return False
    if "not_assets" in dst and asset["id"] in dst["not_assets"]:
        return False
    if "zones" in dst and zone not in dst["zones"]:
        return False
    if "not_zones" in dst and zone in dst["not_zones"]:
        return False
    if "public" in dst and bool(asset.get("ip") and is_public(asset["ip"])) != dst["public"]:
        return False
    if "unknown" in dst and (not declared) != dst["unknown"]:
        return False
    return True


def _covers(branch, ends):
    """`ends`: [(protocolo, asset, zona, declarado)] extremos de destino posibles para el equipo."""
    wanted = set(branch["protocols"])
    return any((not wanted or proto in wanted) and _selector_ok(branch.get("dst"), asset, zone, declared)
               for proto, asset, zone, declared in ends)


def _process(model):
    """El bloque de proceso, solo si el motor de consecuencias también lo daría por válido."""
    proc = model.process
    if not proc or not isinstance(proc, dict):
        return {}
    try:
        return proc if not grid.check_process(proc, set(model.assets)) else {}
    except (TypeError, ValueError, KeyError, AttributeError):
        return {}


def _impact(model, prior_extra, proc):
    """MW sin servicio si se pierde el control de cada activo, y de dónde sale el dato."""
    direct, source = {}, "none"
    if prior_extra and prior_extra.get("scenarios"):
        for s in prior_extra["scenarios"]:
            if s["kind"] == "direct":
                direct[s["label"]] = float(s["unserved_mw"])
        source = "consequence"
    elif proc:
        for b in proc.get("bindings", []):
            direct[b["asset"]] = 1.0
        source = "bindings"
    return direct, source


def analyze(model, prior_extra=None):
    proc = _process(model)
    assumptions = dict(_cq().DEFAULT_ASSUMPTIONS, **(proc.get("assumptions") or {}))
    edges = _cq()._edges(model, assumptions)
    has_decl = any(_cq()._declared(a) for a in model.assets.values())
    explicit = set(proc.get("entries", []))
    entries = {aid: _cq()._entry_reason(model, aid, has_decl, explicit) for aid in model.assets}
    entries = {a: r for a, r in entries.items() if r}

    inbound, outbound = defaultdict(list), defaultdict(list)
    for f in model.flows.values():
        inbound[f["dst"]].append(f["protocol"])
        outbound[f["src"]].append((f["protocol"], f["dst"]))

    def end(pid):
        a = model.assets[pid]
        return dict(a, id=pid), model.zone_of(pid), _cq()._declared(a)

    rules = list(model.detections["rules"])
    invs = list(model.physical["invariants"])
    direct, impact_source = _impact(model, prior_extra, proc)

    reach = {aid: _cq()._reach(edges, aid, assumptions["max_hops"]) for aid in model.assets}
    exposed_from = defaultdict(list)
    for e in entries:
        for a in reach[e]:
            if a != e:
                exposed_from[a].append(e)

    def reach_mw(aid):
        return max([direct.get(aid, 0.0)] + [direct.get(a, 0.0) for a in reach[aid]])

    assets = []
    for aid in sorted(model.assets):
        a = model.assets[aid]
        kind = kind_of(a.get("type"))
        if kind == "other" or not _cq()._declared(a):
            continue
        zone = model.zone_of(aid)
        observed = any(s.startswith(_cq().OBSERVED_PREFIXES) for s in a.get("sources", []))
        expected = [t for t, d in TECHNIQUES.items() if kind in d["kinds"]]
        me = dict(a, id=aid)
        as_victim = [(p, me, zone, True) for p in inbound.get(aid, [])]
        as_endpoint = as_victim + [(p, *end(peer)) for p, peer in outbound.get(aid, []) if peer in model.assets]
        covered, unverified = defaultdict(list), defaultdict(list)
        for r in rules:
            ts = techniques_in(r["refs"])
            if not ts:
                continue
            for t in ts:
                ends = as_endpoint if TECHNIQUES[t].get("role") == "endpoint" else as_victim
                if any(_covers(b, ends) for b in r["scope"]):
                    (covered if observed else unverified)[t].append({"id": r["id"], "kind": "rule", "title": r["title"]})
        for i in invs:
            if i["asset"] == aid:
                for t in techniques_in(i["refs"]):
                    covered[t].append({"id": i["id"], "kind": "invariant", "title": i["title"]})
        cov = {t: covered[t] for t in expected if covered.get(t)}
        gaps = [t for t in expected if t not in cov]
        wsum = sum(TECHNIQUES[t]["weight"] for t in expected) or 1
        gap_w = sum(TECHNIQUES[t]["weight"] for t in gaps)
        gap_frac = gap_w / wsum
        assets.append({
            "id": aid, "type": a.get("type") or "", "kind": kind, "zone": zone or "", "observed": observed,
            "impact_mw": round(reach_mw(aid), 2) if impact_source == "consequence" else None,
            "expected": expected, "covered": cov,
            "unverified": {t: v for t, v in unverified.items() if t in expected and t not in cov},
            "gaps": gaps, "exposed": aid in entries or bool(exposed_from.get(aid)),
            "exposed_from": sorted(exposed_from.get(aid, []))[:5] if aid not in entries else [aid],
            "coverage_pct": round(100 * (1 - gap_frac), 1), "_gap_w": gap_w, "_reach": reach_mw(aid)})

    top = max((x["_reach"] for x in assets), default=0.0)
    for x in assets:
        if top > 0:
            imp = max(MIN_IMPACT, x["_reach"] / top)
        else:
            imp = FALLBACK_IMPACT.get(x["kind"], MIN_IMPACT)
        x["impact_norm"] = round(imp, 3)
        x["priority"] = round(100 * imp * (x["_gap_w"] / TOTAL_WEIGHT) * (0.5 + 0.5 * (1 if x["exposed"] else 0)), 1)
        del x["_gap_w"], x["_reach"]
    assets.sort(key=lambda x: (-x["priority"], x["id"]))

    exp = sum(len(x["expected"]) for x in assets)
    cov_n = sum(len(x["covered"]) for x in assets)
    untagged = [r["id"] for r in rules if not techniques_in(r["refs"])] + \
               [i["id"] for i in invs if not techniques_in(i["refs"])]
    return {"assets": assets, "impact_source": impact_source,
            "summary": {"assets": len(assets), "expected": exp, "covered": cov_n,
                        "pct": round(100 * cov_n / exp, 1) if exp else 0.0,
                        "rules": len(rules), "invariants": len(invs),
                        "blind": sorted(x["id"] for x in assets if not x["observed"]),
                        "untagged": untagged[:50]}}
