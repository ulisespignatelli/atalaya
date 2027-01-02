"""Ficha de un incidente en Markdown, para adjuntar a un caso o a un informe.

Todo lo que viene del modelo (ids, reglas, notas) se escapa con los mismos ayudantes que el runbook: un nombre de
equipo o una nota no pueden inyectar Markdown ni HTML. Solo produce texto: no ejecuta nada.
"""
import datetime

from ..runbook import code, text


def _t(ts):
    if ts is None:
        return "—"
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def render(inc, model_name=""):
    lines = [f"# Incidente {text(inc['id'])}", ""]
    if model_name:
        lines += [f"Planta: {text(model_name)}", ""]
    lines += [f"- Severidad: **{text(inc['severity'])}**", f"- Estado: {text(inc['state_es'])}"
              + (f", asignado a {code(inc['assignee'])}" if inc["assignee"] else ""),
              f"- Ventana: {_t(inc['start'])} a {_t(inc['end'])}",
              f"- Origen: {', '.join(code(a) for a in inc['actors']) or '—'}",
              f"- Destinos: {', '.join(code(a) for a in inc['targets']) or '—'}",
              f"- Zonas: {', '.join(code(z) for z in inc['zones']) or '—'}",
              f"- Alertas: {inc['alerts']} ({inc['events']} evento(s))", ""]
    if inc["techniques"]:
        lines += ["## Cadena de ataque (MITRE ATT&CK for ICS)", ""]
        lines += [f"- {text(t['tactic_es'])}: {code(t['id'])} {text(t['name'])}" for t in inc["techniques"]] + [""]
    imp = inc["impact"]
    if imp:
        lines += ["## Daño posible", "", f"{imp['unserved_mw']:g} MW sin servicio ({imp['unserved_pct']:g} %) {text(imp['basis'])}. "
                  "Es un potencial simulado, no algo que ya ocurrió.", ""]
    lines += ["## Línea de tiempo", ""]
    lines += [f"- {_t(e['ts'])}: {text(e['text'])}" for e in inc["timeline"]] + [""]
    if inc["physics"]:
        lines += ["## Señales físicas vinculadas", "",
                  "Las series del proceso no comparten reloj con la red: se vinculan por equipo alcanzable, no por hora.", ""]
        lines += [f"- {code(p['invariant'])} en {code(p['asset'])} ({text(p['severity'])})" for p in inc["physics"]] + [""]
    if inc["related"]:
        lines += ["## Hallazgos relacionados", ""] + [f"- {code(r['id'])} ({text(r['severity'])}): {text(r['title'])}" for r in inc["related"]] + [""]
    if inc["actions"]:
        lines += ["## Acciones de contención", ""] + [f"- {code(a['id'])} {text(a['title'])}: {text(a['status'])}, riesgo {text(a['risk'])}" for a in inc["actions"]] + [""]
    if inc["steps"]:
        lines += ["## Próximos pasos sugeridos", ""]
        for s in inc["steps"]:
            lines.append(f"- {text(s['text'])}")
            if s["command"]:
                lines.append(f"  - Comando: {code(s['command'])}")
        lines.append("")
    if inc["notes"]:
        lines += ["## Notas del caso", ""] + [f"- {_t(n['ts'])} {code(n['by'])}: {text(n['text'])}" for n in inc["notes"]] + [""]
    if inc["closed"]:
        c = inc["closed"]
        lines += ["## Cierre", "", f"{_t(c['ts'])} por {code(c['by'])}: {text(c['resolution'])}. {text(c['text'])}", ""]
    return "\n".join(lines)
