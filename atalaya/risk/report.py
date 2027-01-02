"""Informes del índice de riesgo en Markdown: uno gerencial (una página) y uno técnico (con el detalle).

Todo lo que viene del modelo (ids, títulos de hallazgos, zonas) se escapa con los ayudantes del runbook. Solo produce
texto: no ejecuta nada.
"""
import datetime

from ..runbook import code, text

ARROW = {"up": "subió", "down": "bajó", "same": "sin cambios"}


def _d(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")


def _money(c):
    return f"{c['amount']:,.0f} {c['currency']}".strip().replace(",", ".")


def _trend_line(t):
    if t["delta"] is None:
        return "Todavía no hay fotos anteriores: guardá una con `risk snapshot` para ver la tendencia."
    way = "up" if t["delta"] > 0.05 else "down" if t["delta"] < -0.05 else "same"
    return f"Respecto de la última foto ({t['previous']:g}) el riesgo {ARROW[way]}" + (f" {abs(t['delta']):g} puntos." if way != "same" else ".")


def executive(info, model_name=""):
    L = ["# Riesgo OT: resumen para la gerencia", ""]
    if model_name:
        L += [f"Planta: {text(model_name)}", ""]
    L += [f"**Índice: {info['index']:g} de 100 ({text(info['level_es'])}).** {_trend_line(info['trend'])}", ""]
    top = sorted(info["components"], key=lambda c: -c["points"])[:3]
    L += ["## Qué lo explica", ""]
    L += [f"- {text(c['name'])}: {c['value']:g} de 100, aporta {c['points']:g} puntos" for c in top] + [""]
    if info["weakest_link"]["applies"]:
        L += [f"El índice está sostenido por un solo punto débil ({text(info['weakest_link']['name'])}), aunque el promedio sea menor.", ""]
    c = info["cost"]
    if c:
        L += ["## Lo que podría costar", "",
              f"Si un atacante lograra lo peor que hoy es alcanzable ({c['mw']:g} MW sin servicio) y la recuperación llevara "
              f"{c['hours']:g} h, la pérdida por energía no servida sería de unos **{_money(c)}**. Es una simulación con el costo por MWh "
              "de la política, no una predicción.", ""]
    if info["plan"]:
        L += ["## Qué decidir primero", "", "En este orden, resolver estos puntos es lo que más reduce el riesgo:", ""]
        L += [f"{i}. {text(w['title'])} (acumulado: el índice quedaría en {w['index_after']:g})" for i, w in enumerate(info["plan"][:3], 1)] + [""]
    if info["open_incidents"]:
        L += [f"Hay **{info['open_incidents']} incidente(s) abierto(s)**.", ""]
    L += ["---", "El índice sirve para priorizar y comparar en el tiempo; no es una probabilidad ni una medida absoluta."]
    return "\n".join(L) + "\n"


def technical(info, model_name=""):
    L = ["# Riesgo OT: informe técnico", ""]
    if model_name:
        L += [f"Planta: {text(model_name)}", ""]
    L += [f"Índice **{info['index']:g}** ({text(info['level_es'])}); promedio ponderado {info['raw']:g}. {_trend_line(info['trend'])}", "",
          "## Componentes", "", "| Componente | Valor | Peso | Puntos |", "|---|---|---|---|"]
    L += [f"| {text(c['name'])} | {c['value']:g} | {c['weight']:g} | {c['points']:g} |" for c in info["components"]] + [""]
    for c in info["components"]:
        if c["drivers"]:
            L += [f"### {text(c['name'])}", ""]
            L += [f"- {code(d['id'])} ({text(d['severity'])}): {text(d['title'])}" for d in c["drivers"]] + [""]
    if info["plan"]:
        L += ["## Plan de reducción (acumulativo)", "", "| Paso | Hallazgo | Baja | Índice después |", "|---|---|---|---|"]
        L += [f"| {i} | {code(w['id'])} {text(w['title'])} | {w['gain']:g} | {w['index_after']:g} |" for i, w in enumerate(info["plan"], 1)] + [""]
    if info["zones"]:
        L += ["## Zonas", "", "| Zona | Puntaje |", "|---|---|"] + [f"| {text(z)} | {v:g} |" for z, v in sorted(info["zones"].items(), key=lambda kv: -kv[1])] + [""]
    if info["assets"]:
        L += ["## Equipos con más peso", "", "| Equipo | Zona | Tipo | Puntos | MW en juego |", "|---|---|---|---|---|"]
        L += [f"| {code(a['id'])} | {text(a['zone'])} | {text(a['type'])} | {a['points']:g} | {'' if a['impact_mw'] is None else format(a['impact_mw'], 'g')} |" for a in info["assets"]] + [""]
    if info["trend"]["series"]:
        L += ["## Tendencia", ""] + [f"- {_d(s['ts'])}: {s['index']:g}" + (f" ({text(s['label'])})" if s["label"] else "") for s in info["trend"]["series"][-12:]] + [""]
    L += ["## Método", "", "Ver docs/RIESGO.md. Las fotos de tendencia no están encadenadas: muestran evolución, no son prueba."]
    return "\n".join(L) + "\n"
