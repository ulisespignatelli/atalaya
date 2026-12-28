"""Ejecuta reglas sobre capturas y devuelve alertas.

Las alertas se agrupan para que una regla no inunde el resultado: sin umbral, los eventos
repetidos de un mismo par origen/destino se cuentan en una sola alerta mientras no pasen
`suppress_s` segundos; con umbral, se alerta al juntar `count` eventos dentro de `window_s`.
"""
from collections import Counter, deque

from .events import iter_events
from .rules import Context

MAX_ALERTS_PER_RULE = 200
MAX_ALERTS = 5000
MAX_GROUPS = 20_000


def _group_key(rule, ev):
    parts = []
    for g in rule.threshold["group_by"]:
        parts.append({"src": ev.src_ip, "dst": ev.dst_ip, "function": ev.function, "port": ev.port}[g])
    return tuple(parts)


def _alert(rule, ev, ctx, count, ts, last_ts):
    return {"rule": rule.id, "severity": rule.severity, "ts": ts, "last_ts": last_ts, "count": count,
            "src_ip": ev.src_ip, "dst_ip": ev.dst_ip,
            "src": ctx.info(ev.src_ip).asset or "", "dst": ctx.info(ev.dst_ip).asset or "",
            "protocol": ev.protocol, "port": ev.port, "function": ev.function, "capture": ev.capture}


def run_rules(rules, captures, model=None):
    """Devuelve el resultado de la detección: reglas, alertas, capturas y eventos analizados."""
    ctx = Context(model)
    if model is None:
        needing = [r.id for r in rules if r.needs_model]
        if needing:
            raise ValueError("estas reglas necesitan un modelo de planta (activos o zonas): "
                             + ", ".join(needing))
    alerts, suppressed = [], Counter()
    per_rule = Counter()
    windows = {r.id: {} for r in rules if r.threshold}
    recent = {r.id: {} for r in rules if not r.threshold}
    events = 0
    for path in captures:
        for ev in iter_events(path):
            events += 1
            for rule in rules:
                if not rule.matches(ev, ctx):
                    continue
                if rule.threshold:
                    groups = windows[rule.id]
                    key = _group_key(rule, ev)
                    dq = groups.get(key)
                    if dq is None:
                        if len(groups) >= MAX_GROUPS:
                            suppressed[rule.id] += 1
                            continue
                        dq = groups[key] = deque()
                    dq.append(ev.ts)
                    while dq and ev.ts - dq[0] > rule.threshold["window_s"]:
                        dq.popleft()
                    if len(dq) >= rule.threshold["count"]:
                        if per_rule[rule.id] < MAX_ALERTS_PER_RULE and len(alerts) < MAX_ALERTS:
                            alerts.append(_alert(rule, ev, ctx, len(dq), dq[0], ev.ts))
                            per_rule[rule.id] += 1
                        else:
                            suppressed[rule.id] += 1
                        dq.clear()
                else:
                    key = (ev.src_ip, ev.dst_ip, ev.port, ev.function)
                    last = recent[rule.id].get(key)
                    if last is not None and ev.ts - last["last_ts"] <= rule.suppress_s:
                        last["count"] += 1
                        last["last_ts"] = max(last["last_ts"], ev.ts)
                        continue
                    if per_rule[rule.id] >= MAX_ALERTS_PER_RULE or len(alerts) >= MAX_ALERTS:
                        suppressed[rule.id] += 1
                        continue
                    a = _alert(rule, ev, ctx, 1, ev.ts, ev.ts)
                    alerts.append(a)
                    per_rule[rule.id] += 1
                    if len(recent[rule.id]) < MAX_GROUPS:
                        recent[rule.id][key] = a
    alerts.sort(key=lambda a: (a["ts"], a["rule"]))
    import os
    return {"rules": [r.meta() for r in rules], "alerts": alerts,
            "captures": [os.path.basename(p) for p in captures],
            "events": events, "suppressed": dict(suppressed)}
