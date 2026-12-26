"""Runbook de contención en Markdown, generado a partir del modelo.

Solo produce texto: no ejecuta nada ni toca ningún equipo. Todo lo que sale del modelo (nombres,
ids, notas) puede venir de archivos o capturas no confiables, así que se escapa antes de
escribirlo para que no pueda inyectar Markdown ni HTML en el documento.
"""
import re

from . import functions as fn
from .engines import flow_key
from .engines.isolation import NAMES, outside_group

_CONTROL = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_SPECIAL = {"\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]", "|": "\\|",
            "#": "\\#", "~": "\\~", "!": "\\!", "&": "&amp;", "<": "&lt;", ">": "&gt;"}
LIMIT = 200
CRITICALITY = {"high": "alta", "medium": "media", "low": "baja"}


def _clean(value):
    text = _CONTROL.sub(" ", str(value)).strip()
    return text[:LIMIT] + ("…" if len(text) > LIMIT else "")


def text(value):
    """Texto libre escapado para usarlo en una línea o en una celda de tabla."""
    return "".join(_SPECIAL.get(ch, ch) for ch in _clean(value))


def code(value):
    """Valor literal (ids, IP, puertos) dentro de un bloque de código en línea."""
    s = _clean(value) or " "
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _table(header, rows):
    if not rows:
        return ["_Ninguno._", ""]
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return lines + [""]


def build_scenario(model, zones=(), assets=(), shutdown=(), outside=False):
    """Arma un escenario validando que todo lo pedido exista. Lanza ValueError si no."""
    missing = [z for z in zones if z not in model.zones]
    missing += [a for a in list(assets) + list(shutdown) if a not in model.assets]
    if missing:
        raise ValueError("no existe en el modelo: " + ", ".join(sorted(set(map(str, missing)))))
    isolate = set(assets) | (outside_group(model) if outside else set())
    if not (zones or isolate or shutdown):
        raise ValueError("no hay nada que aislar: indicá zonas, equipos, equipos a apagar o --outside")
    parts = []
    if outside:
        parts.append("IT, terceros y exterior")
    parts += [f"zona {z}" for z in zones] + [f"equipo {a}" for a in assets]
    label = ("Aislar " + ", ".join(parts)) if parts else "Apagar equipos"
    if shutdown:
        label += (" y " if parts else ": ") + "apagar " + ", ".join(shutdown)
    return fn.Scenario(label, isolate_assets=isolate, shutdown=shutdown, zones=zones)


def render_runbook(model, scenario):
    cut_keys = scenario.cut_flows(model)
    cut = sorted((f for f in model.flows.values() if flow_key(f) in cut_keys), key=flow_key)
    status = fn.evaluate(model, scenario) if model.functions else {}
    plan = fn.recovery(model.functions) if model.functions else {"order": [], "finish": {}, "cycle": []}
    name = model.meta.get("name") or "planta"
    L = [f"# Runbook de contención: {text(scenario.label)}", "",
         f"> Generado por Atalaya a partir del modelo de {text(name)}. **No ejecuta ningún cambio.** "
         "Revisalo con operaciones antes de usarlo: refleja lo que está declarado en el modelo, "
         "que puede estar desactualizado.", "", "## 1. Alcance", ""]
    if scenario.zones:
        L.append("- Zonas aisladas: " + ", ".join(code(z) for z in scenario.zones))
    group = sorted(scenario.isolate_assets)
    if group:
        shown = ", ".join(code(a) for a in group[:15]) + (f" y {len(group) - 15} más" if len(group) > 15 else "")
        L.append(f"- Equipos que quedan del lado aislado: {shown}")
    if scenario.shutdown:
        L.append("- Equipos a apagar: " + ", ".join(code(a) for a in sorted(scenario.shutdown)))
    L += [f"- Comunicaciones que se cortan: **{len(cut)}**", "", "## 2. Qué cortar", ""]
    rows = []
    for f in cut:
        zs, zd = model.zone_of(f["src"]), model.zone_of(f["dst"])
        conduit = model.find_conduit(zs, zd, f.get("port", 0)) if zs and zd else None
        rows.append([code(flow_key(f)), code(f["src"]), code(f["dst"]),
                     text(f.get("protocol") or "—"), code(conduit["id"]) if conduit else "—"])
    L += _table(["Flujo", "Origen", "Destino", "Protocolo", "Conducto a bloquear"], rows)
    if status:
        L += ["## 3. Qué pasa con las funciones", ""]
        rows = []
        for fid in sorted(status, key=lambda k: (-fn._RANK[status[k]["status"]], k)):
            f, st = model.functions[fid], status[fid]
            rows.append([text(f["name"]), text(CRITICALITY[f["criticality"]]), NAMES[st["status"]],
                         text("; ".join(st["reasons"]) or "—")])
        L += _table(["Función", "Criticidad", "Estado", "Motivo"], rows)
        manual = [(fid, model.functions[fid]) for fid in sorted(status)
                  if status[fid]["status"] == fn.DEGRADED and model.functions[fid]["fallback_note"]]
        if manual:
            L += ["### Operación manual", ""]
            L += [f"- **{text(f['name'])}**: {text(f['fallback_note'])}" for _, f in manual]
            L.append("")
        affected = [fid for fid in plan["order"] if status.get(fid, {}).get("status") != fn.OK]
        L += ["## 4. Recuperación", "",
              "Orden sugerido para las funciones afectadas. Los minutos suponen que lo que no depende "
              "entre sí se recupera en paralelo.", ""]
        rows = []
        for n, fid in enumerate(affected, 1):
            f = model.functions[fid]
            fin, rto = plan["finish"][fid], f["rto_minutes"]
            ok = "—" if rto is None else ("sí" if fin <= rto else "**NO**")
            rows.append([str(n), text(f["name"]), f"{f['recovery_minutes']:g}", f"{fin:g}",
                         "—" if rto is None else f"{rto:g}", ok])
        L += _table(["Paso", "Función", "Min propios", "Lista al minuto", "RTO", "¿Cumple?"], rows)
        if plan["cycle"]:
            L += ["> **Atención:** hay dependencias circulares entre " + ", ".join(code(c) for c in plan["cycle"])
                  + ". No hay un orden de recuperación válido hasta romper el ciclo.", ""]
    L += ["## 5. Verificación", "",
          "1. Confirmar con una captura nueva que los flujos de la sección 2 dejaron de aparecer: "
          "`atalaya import capture captura.pcap` y revisar los hallazgos de `drift`.",
          "2. Confirmar con operaciones que las funciones degradadas están en modo manual.",
          "3. Registrar la hora del corte y quién lo autorizó.", ""]
    return "\n".join(L)
