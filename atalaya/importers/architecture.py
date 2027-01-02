"""Importa una arquitectura de referencia (formato de der-ot-security).

Claves: meta, zones, assets, conduits, flows. Se admite además `cidrs` en cada
zona para asignar activos por subred.
"""
import json
import os

from ..capture.protocols import canonical_protocol
from ..model import ModelError, read_json


def import_architecture(path, model):
    try:
        d = read_json(path)
        source = f"arquitectura:{os.path.basename(path)}"
        warnings = []
        title = (d.get("meta") or {}).get("title")
        if title:
            model.meta.setdefault("name", title)
        for z in d.get("zones", []):
            model.upsert_zone(z["id"], name=z.get("name"), short=z.get("short"),
                              purdue=z.get("purdue"), description=z.get("description"),
                              cidrs=z.get("cidrs", []))
        for a in d.get("assets", []):
            model.upsert_asset(id=a["id"], ip=a.get("ip"), source=source, name=a.get("name"),
                               zone=a.get("zone"), type=a.get("type"),
                               notes=a.get("description"), criticality=a.get("criticality"))
        for c in d.get("conduits", []):
            model.add_conduit(c["from"], c["to"], c.get("port", 0), c.get("protocol", ""),
                              c.get("purpose", ""), id=c.get("id"))
        for fl in d.get("flows", []):
            src, dst = model.find_asset(fl["src"]), model.find_asset(fl["dst"])
            if not src or not dst:
                warnings.append(f"Flujo {fl.get('id')}: activo inexistente, se omite")
                continue
            model.upsert_flow(src, dst, fl.get("port", 0), "tcp",
                              protocol=canonical_protocol(fl.get("protocol", "")), declared=True,
                              source=source, flow_id=fl.get("id"))
        model.check_shapes()
        return warnings
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ModelError(f"arquitectura mal formada en {path}: {exc!r}") from exc
