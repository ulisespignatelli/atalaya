"""Motor de segmentación: compara los flujos con las zonas y conductos (IEC 62443)."""
from ..model import is_public
from . import Engine, Finding, flow_key, register

REF_ZC = "IEC 62443-3-2 (zonas y conductos)"
REF_PURDUE = "Modelo Purdue / IEC 62443-3-3 SR 5.1"


@register
class Segmentation(Engine):
    name = "segmentation"
    title = "Segmentación: zonas y conductos"

    def run(self, model):
        out = []
        unzoned = sorted(i for i, a in model.assets.items() if not model.zone_of(i))
        if unzoned:
            out.append(Finding(
                "seg:unzoned", "medium", "Activos sin zona asignada",
                f"{len(unzoned)} activo(s) no pertenecen a ninguna zona, así que no se puede "
                f"evaluar su segmentación: {', '.join(unzoned[:8])}{'…' if len(unzoned) > 8 else ''}.",
                assets=unzoned, refs=[REF_ZC]))

        rules_are_policy = not model.conduits
        if rules_are_policy and any(
                f["declared"] and model.zone_of(f["src"]) and model.zone_of(f["dst"])
                and model.zone_of(f["src"]) != model.zone_of(f["dst"]) for f in model.flows.values()):
            out.append(Finding(
                "seg:no-conduits-defined", "info", "El modelo no define conductos",
                "Solo hay reglas declaradas, así que se toma cada regla permitida como la política "
                "autorizada. Para evaluar el diseño de zonas importá una arquitectura con conductos.",
                refs=[REF_ZC]))

        for f in sorted(model.flows.values(), key=lambda x: x["id"]):
            zs, zd = model.zone_of(f["src"]), model.zone_of(f["dst"])
            key = flow_key(f)
            label = f"{f['src']} ({zs}) → {f['dst']} ({zd}) {f.get('protocol') or ''}/{f['port']}"
            if zs is None or zd is None:
                continue
            authorized_by_rule = rules_are_policy and f["declared"]
            if zs != zd and not authorized_by_rule and not model.find_conduit(zs, zd, f["port"]):
                answered = f["answered"] is not False
                sev = "high" if f["observed"] and answered else "medium"
                origin = "observado en la captura" if f["observed"] else "declarado"
                note = "" if answered else " (sin respuesta: probable sondeo)"
                out.append(Finding(
                    f"seg:noconduit:{key}", sev, "Flujo entre zonas sin conducto declarado",
                    f"{label}, {origin}{note}. No existe un conducto de {zs} a {zd} que lo cubra.",
                    assets=[f["src"], f["dst"]], flows=[key], refs=[REF_ZC]))
            rs, rd = model.zone_rank(zs), model.zone_rank(zd)
            if rs is not None and rd is not None and rs >= 4 and rd <= 2:
                out.append(Finding(
                    f"seg:purdue-jump:{key}", "high",
                    "Acceso directo desde IT o terceros al nivel de planta",
                    f"{label}. Va de un nivel {rs:g} a uno {rd:g} sin pasar por una zona "
                    "intermedia (DMZ industrial).",
                    assets=[f["src"], f["dst"]], flows=[key], refs=[REF_PURDUE]))

        for aid, a in sorted(model.assets.items()):
            if not a.get("ip") or not is_public(a["ip"]):
                continue
            zid = model.zone_of(aid)
            if zid and model.zone_rank(zid) == 5.0:
                continue
            keys = [flow_key(f) for f in model.flows.values()
                    if f["observed"] and aid in (f["src"], f["dst"])]
            if keys:
                out.append(Finding(
                    f"seg:public-ip:{aid}", "high", "Tráfico industrial con una dirección pública",
                    f"{aid} ({a['ip']}) es una IP pública y participa en {len(keys)} flujo(s) "
                    "de protocolos industriales observados. Esos protocolos no deberían "
                    "cruzar hacia o desde internet.",
                    assets=[aid], flows=keys, refs=[REF_ZC]))
        return out
