"""Importa los CSV de la skill ot-segmentation-review (activos y reglas de firewall).

activos.csv: name,ip,type[,level,zone,criticality,notes]
reglas.csv : rule_id,src,dst,protocol,port,transport,action,comment
"""
import csv
import ipaddress
import os

from .. import purdue
from ..model import slug


def _rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _num(v):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def import_assets_csv(path, model):
    source = f"csv-activos:{os.path.basename(path)}"
    warnings = []
    for i, r in enumerate(_rows(path), start=2):
        name = (r.get("name") or "").strip()
        if not name:
            warnings.append(f"{os.path.basename(path)} fila {i}: sin nombre, se omite")
            continue
        zone_name = (r.get("zone") or "").strip()
        zid = None
        if zone_name:
            zid = slug(zone_name)
            model.upsert_zone(zid, name=zone_name)
        level = _num(r.get("level"))
        if level is None:
            level = purdue.infer_level(r.get("type"))
        model.upsert_asset(id=slug(name), ip=(r.get("ip") or "").strip() or None, source=source,
                           name=name, type=(r.get("type") or "").strip(), zone=zid,
                           criticality=(r.get("criticality") or "").strip().lower(),
                           level=level, notes=(r.get("notes") or "").strip())
    model.check_shapes()
    return warnings


def _resolve(model, ref, source, warnings, rule):
    ref = (ref or "").strip()
    if not ref or ref.lower() == "any" or "/" in ref:
        warnings.append(f"Regla {rule}: origen o destino genérico ({ref or 'vacío'}), se omite")
        return None
    aid = model.find_asset(ref)
    if aid:
        return aid
    try:
        ipaddress.ip_address(ref)
        return model.upsert_asset(ip=ref, source=source)
    except ValueError:
        warnings.append(f"Regla {rule}: {ref} no está en el inventario, se crea sin zona")
        return model.upsert_asset(id=slug(ref), name=ref, source=source)


def import_rules_csv(path, model):
    source = f"csv-reglas:{os.path.basename(path)}"
    warnings, denied = [], 0
    for r in _rows(path):
        rule = (r.get("rule_id") or "").strip() or "?"
        if (r.get("action") or "allow").strip().lower() not in ("allow", "permit", "accept"):
            denied += 1
            continue
        src = _resolve(model, r.get("src"), source, warnings, rule)
        dst = _resolve(model, r.get("dst"), source, warnings, rule)
        if not src or not dst:
            continue
        try:
            port = int(str(r.get("port") or "0").strip())
        except ValueError:
            port = 0
            warnings.append(f"Regla {rule}: puerto no numérico, se toma como cualquiera")
        model.upsert_flow(src, dst, port, (r.get("transport") or "tcp").strip().lower(),
                          protocol=(r.get("protocol") or "").strip().lower(), declared=True,
                          source=source, flow_id=rule if rule != "?" else None)
    if denied:
        warnings.append(f"{denied} regla(s) de denegación ignoradas (solo se modelan las permitidas)")
    model.check_shapes()
    return warnings
