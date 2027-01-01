"""Evalúa invariantes sobre series de tiempo y agrupa las violaciones en episodios.

Las muestras que violan una invariante y están pegadas (a menos de `merge_s` segundos) forman un
episodio. Si la serie trae una columna de etiqueta (1 = ataque), también se mide qué tan bien se
detectó: ataques detectados, tiempo hasta detectar, falsos episodios y precisión por muestra.
"""
import os

from .invariants import Invariant  # noqa: F401
from .series import header_of, load_series, SeriesError

MAX_ALERTS_PER_INV = 200
MAX_ALERTS = 5000
MAX_SEGMENTS = 200


def _episodes(inv, check, times, n):
    eps, cur = [], None
    for i in range(n):
        dev = check(i)
        if not dev or dev <= 0:
            continue
        t = times[i]
        if cur is not None and t - cur["end"] <= inv.merge_s:
            cur["end"], cur["i1"] = t, i
            cur["samples"] += 1
            cur["peak"] = max(cur["peak"], dev)
        else:
            if cur is not None and cur["samples"] >= inv.min_samples:
                eps.append(cur)
            cur = {"start": t, "end": t, "i0": i, "i1": i, "samples": 1, "peak": dev}
    if cur is not None and cur["samples"] >= inv.min_samples:
        eps.append(cur)
    return eps


def _segments(labels, times):
    segs, start = [], None
    for i, v in enumerate(labels):
        if v and start is None:
            start = i
        elif not v and start is not None:
            segs.append((start, i - 1))
            start = None
    if start is not None:
        segs.append((start, len(labels) - 1))
    return [(a, b, times[a], times[b]) for a, b in segs]


def run_invariants(invariants, paths, time_col=None, time_format=None, step=1.0, label_col=None):
    needed = list(dict.fromkeys(s for inv in invariants for s in inv.signals))
    alerts, suppressed, per_inv = [], {}, {}
    rows, files = 0, []
    ev = {"attacks": 0, "detected": 0, "ttd": [], "episodes": 0, "false_episodes": 0,
          "tp": 0, "fp": 0, "fn": 0, "segments": []}
    for path in paths:
        header = header_of(path)
        missing = sorted(s for s in needed if s not in header)
        if missing:
            raise SeriesError(f"{os.path.basename(str(path))}: faltan columnas usadas por las invariantes: "
                              + ", ".join(m[:40] for m in missing[:8]))
        s = load_series(path, needed, time_col, time_format, step, label_col)
        rows += s.rows
        files.append(s.name)
        covered = bytearray(s.rows)
        file_eps = []
        for inv in invariants:
            for e in _episodes(inv, inv.checker(s.data, s.times), s.times, s.rows):
                e["inv"] = inv
                file_eps.append(e)
                for i in range(e["i0"], e["i1"] + 1):
                    covered[i] = 1
        file_eps.sort(key=lambda e: (e["start"], e["inv"].id))
        for e in file_eps:
            inv = e["inv"]
            if per_inv.get(inv.id, 0) >= MAX_ALERTS_PER_INV or len(alerts) >= MAX_ALERTS:
                suppressed[inv.id] = suppressed.get(inv.id, 0) + 1
                continue
            per_inv[inv.id] = per_inv.get(inv.id, 0) + 1
            alerts.append({"invariant": inv.id, "severity": inv.severity, "asset": inv.asset,
                           "start": e["start"], "end": e["end"], "samples": e["samples"],
                           "peak": float(e["peak"]), "signals": list(inv.signals), "source": s.name})
        if s.labels is not None:
            segs = _segments(s.labels, s.times)
            ev["episodes"] += len(file_eps)
            for e in file_eps:
                hit = any(e["i0"] <= b and e["i1"] >= a for a, b, _, _ in segs)
                ev["false_episodes"] += 0 if hit else 1
            for i in range(s.rows):
                lab = s.labels[i]
                ev["tp"] += 1 if lab and covered[i] else 0
                ev["fp"] += 1 if (not lab) and covered[i] else 0
                ev["fn"] += 1 if lab and not covered[i] else 0
            for a, b, ta, tb in segs:
                hits = [e for e in file_eps if e["i0"] <= b and e["i1"] >= a]
                ev["attacks"] += 1
                if hits:
                    ev["detected"] += 1
                    first = min(hits, key=lambda e: e["start"])
                    ev["ttd"].append(max(0.0, first["start"] - ta))
                if len(ev["segments"]) < MAX_SEGMENTS:
                    ev["segments"].append({
                        "source": s.name, "start": ta, "end": tb, "detected": bool(hits),
                        "ttd_s": max(0.0, min(e["start"] for e in hits) - ta) if hits else None,
                        "by": sorted({e["inv"].id for e in hits})[:10]})
    evaluation = None
    if label_col:
        tp, fp, fn = ev["tp"], ev["fp"], ev["fn"]
        evaluation = {
            "label": label_col[:64], "attacks": ev["attacks"], "detected": ev["detected"],
            "mean_ttd_s": (sum(ev["ttd"]) / len(ev["ttd"])) if ev["ttd"] else None,
            "episodes": ev["episodes"], "false_episodes": ev["false_episodes"],
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "segments": ev["segments"]}
    return {"invariants": [i.meta() for i in invariants], "alerts": alerts, "files": files,
            "rows": rows, "suppressed": suppressed, "evaluation": evaluation}
