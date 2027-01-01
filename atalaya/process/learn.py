"""Propone invariantes a partir de datos de operación normal.

No es una caja negra: genera un archivo de invariantes legible que hay que REVISAR antes de usarlo.
Aprende, por señal, el rango y la velocidad máxima de cambio vistos (con un margen), y busca pares
de señales con relación lineal casi perfecta (potencia contra corriente, medidores redundantes).
Sirve tanto como el dato: si los datos "normales" ya traen un ataque, la regla lo da por normal.
"""
import math
import re
from array import array

from .invariants import SCHEMA, parse_invariants
from .series import load_series, header_of

MAX_LEARN_ROWS = 300_000
MAX_REL_COLS = 40
MAX_REL_ROWS = 5000
MAX_PAIRS = 30


def _slug(name, used):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "senal"
    base, n = s, 2
    while s in used:
        s = f"{base}-{n}"
        n += 1
    used.add(s)
    return s


def _plain(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:28] or "senal"


def _longest_hold(col, times, n):
    """Mayor tiempo seguido (s) con el mismo valor exacto, y proporción de pasos sin cambio."""
    best, t0, zero, steps = 0.0, None, 0, 0
    for i in range(1, n):
        a, b = col[i - 1], col[i]
        if a != a or b != b:
            t0 = None
            continue
        steps += 1
        if a == b:
            zero += 1
            if t0 is None:
                t0 = times[i - 1]
            best = max(best, times[i] - t0)
        else:
            t0 = None
    return best, (zero / steps if steps else 1.0)


def _uniq(base, used):
    s, n = base, 2
    while s in used:
        s = f"{base}-{n}"
        n += 1
    used.add(s)
    return s


def _round(v):
    return float(f"{v:.6g}")


def learn_invariants(path, time_col=None, time_format=None, step=1.0, margin=0.1, asset="",
                     exclude=(), severity="medium"):
    if not isinstance(margin, (int, float)) or isinstance(margin, bool) or not (0 <= margin <= 5):
        raise ValueError("el margen tiene que estar entre 0 y 5")
    cols = [c for c in header_of(path) if c != time_col and c not in exclude]
    s = load_series(path, cols, time_col, time_format, step)
    n = min(s.rows, MAX_LEARN_ROWS)
    used, items, stats = set(), [], {}
    for name in cols:
        col = s.data[name]
        vals = [v for v in col[:n] if v == v]
        if len(vals) < 10:
            continue
        lo, hi = min(vals), max(vals)
        span = hi - lo
        pad = span * margin if span > 0 else max(abs(hi) * margin, 1e-6)
        mx = 0.0
        for i in range(1, n):
            a, b = col[i - 1], col[i]
            dt = s.times[i] - s.times[i - 1]
            if a == a and b == b and dt > 0:
                mx = max(mx, abs(b - a) / dt)
        stats[name] = (lo, hi, span, vals)
        slug = _slug(name, used)
        base = {"severity": severity, "min_samples": 2}
        if asset:
            base["asset"] = asset
        items.append({"id": f"range-{slug}", "title": f"{name} dentro de su rango normal", "type": "range",
                      "signal": name, "min": _round(lo - pad), "max": _round(hi + pad),
                      "description": f"Aprendido de {s.name}: visto entre {_round(lo)} y {_round(hi)}.", **base})
        if mx > 0 and span > 0:
            items.append({"id": f"rate-{slug}", "title": f"{name} cambia a una velocidad normal", "type": "rate",
                          "signal": name, "max_per_s": _round(mx * (1 + max(margin, 0.5)) + 1e-9),
                          "description": f"Aprendido de {s.name}: velocidad máxima vista {_round(mx)} por segundo.",
                          **{**base, "min_samples": 1}})
        hold, zero_frac = _longest_hold(col, s.times, n)
        if span > 0 and zero_frac < 0.05:  # señal con ruido continuo: si se queda quieta, algo pasa
            win = max(30.0, math.ceil(hold * 3 / 10) * 10)
            items.append({"id": f"flatline-{slug}", "title": f"{name} no está congelada", "type": "flatline",
                          "signal": name, "window_s": win, "eps": 0, **{**base, "min_samples": 1},
                          "description": f"Aprendido de {s.name}: nunca estuvo quieta más de {_round(hold)} s."})
    # relaciones lineales entre señales que varían
    varying = [c for c in cols if c in stats and stats[c][2] > 0][:MAX_REL_COLS]
    stride = max(1, n // MAX_REL_ROWS)
    idx = [i for i in range(0, n, stride)]
    cand = []
    for a in range(len(varying)):
        for b in range(a + 1, len(varying)):
            x, y = s.data[varying[a]], s.data[varying[b]]
            pts = [(x[i], y[i]) for i in idx if x[i] == x[i] and y[i] == y[i]]
            if len(pts) < 50:
                continue
            mx_ = sum(p[0] for p in pts) / len(pts)
            my_ = sum(p[1] for p in pts) / len(pts)
            sxx = sum((p[0] - mx_) ** 2 for p in pts)
            syy = sum((p[1] - my_) ** 2 for p in pts)
            sxy = sum((p[0] - mx_) * (p[1] - my_) for p in pts)
            if sxx <= 0 or syy <= 0:
                continue
            r = sxy / math.sqrt(sxx * syy)
            if abs(r) >= 0.995:
                cand.append((abs(r), varying[a], varying[b], sxy / sxx, my_ - (sxy / sxx) * mx_))
    cand.sort(reverse=True)
    for r, xn, yn, k, c in cand[:MAX_PAIRS]:
        x, y = s.data[xn], s.data[yn]
        res = 0.0
        for i in range(n):
            if x[i] == x[i] and y[i] == y[i]:
                res = max(res, abs(y[i] - (k * x[i] + c)))
        items.append({"id": _uniq(f"relation-{_plain(yn)}-{_plain(xn)}", used),
                      "title": f"{yn} coherente con {xn}", "type": "relation", "y": yn, "x": xn,
                      "slope": _round(k), "intercept": _round(c), "tol": _round(res * 1.5 + 1e-9),
                      "description": f"Aprendido de {s.name}: correlación {r:.4f}, mayor error visto {_round(res)}.",
                      "severity": severity, "min_samples": 2, **({"asset": asset} if asset else {})})
    if not items:
        raise ValueError("no se pudo aprender nada: hacen falta columnas numéricas con al menos 10 datos")
    doc = {"schema": SCHEMA, "meta": {"learned_from": s.name, "rows": n, "margin": margin,
                                       "aviso": "Revisar antes de usar: aprendido de datos que se suponen normales."},
           "invariants": items[:1000]}
    parse_invariants(doc)  # lo que genero tiene que pasar mi propia validación
    return doc
