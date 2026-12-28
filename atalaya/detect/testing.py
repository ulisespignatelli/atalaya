"""Pruebas de reglas: cada regla trae capturas con el resultado esperado.

Una regla se prueba corriendo solo esa regla contra la captura indicada y comparando la cantidad de
alertas (y, si se pide, los orígenes). Todo lo que la regla nombra (capturas, modelos) tiene que
estar dentro de la carpeta de reglas: no se aceptan rutas absolutas, `..` ni enlaces que salgan.
"""
import os

from ..capture.pcap import PcapError
from ..model import Model, ModelError
from .rules import RuleError
from .run import run_rules

MAX_CAPTURE_BYTES = 64 * 1024 * 1024
MAX_MODEL_BYTES = 8 * 1024 * 1024


def safe_join(base, rel, max_bytes):
    """Resuelve `rel` dentro de `base` o lanza RuleError."""
    if not rel or "\x00" in rel or os.path.isabs(rel) or rel.startswith(("/", "\\")) or ":" in rel:
        raise RuleError(f"ruta no permitida: {rel[:60]!r}")
    root = os.path.realpath(base)
    path = os.path.realpath(os.path.join(root, rel))
    if os.path.commonpath([root, path]) != root:
        raise RuleError(f"la ruta sale de la carpeta de reglas: {rel[:60]!r}")
    if not os.path.isfile(path):
        raise RuleError(f"no existe el archivo: {rel[:60]!r}")
    if os.path.getsize(path) > max_bytes:
        raise RuleError(f"archivo demasiado grande: {rel[:60]!r}")
    return path


def run_rule_tests(rules, directory):
    """Corre las pruebas de todas las reglas. Devuelve una lista de resultados."""
    results = []
    for rule in rules:
        if not rule.tests:
            results.append({"rule": rule.id, "test": "(sin pruebas)", "ok": False,
                            "detail": "la regla no tiene pruebas: agregá al menos una con alertas y una sin alertas"})
            continue
        if not any(t["alerts"] > 0 for t in rule.tests) or not any(t["alerts"] == 0 for t in rule.tests):
            results.append({"rule": rule.id, "test": "(cobertura)", "ok": False,
                            "detail": "hace falta una prueba que alerte y otra que no alerte (falsos positivos)"})
        for t in rule.tests:
            try:
                capture = safe_join(directory, t["capture"], MAX_CAPTURE_BYTES)
                model = None
                if t["model"]:
                    model = Model.load(safe_join(directory, t["model"], MAX_MODEL_BYTES))
                elif rule.needs_model:
                    raise RuleError("la regla usa activos o zonas: la prueba tiene que indicar un 'model'")
                out = run_rules([rule], [capture], model)
            except (RuleError, ModelError, PcapError, OSError, ValueError) as exc:
                results.append({"rule": rule.id, "test": t["name"], "ok": False, "detail": str(exc)})
                continue
            got = len(out["alerts"])
            problems = []
            if got != t["alerts"]:
                problems.append(f"se esperaban {t['alerts']} alerta(s) y hubo {got}")
            if "src" in t:
                srcs = sorted({a["src_ip"] for a in out["alerts"]})
                if srcs != t["src"]:
                    problems.append(f"orígenes esperados {t['src']} y obtenidos {srcs}")
            results.append({"rule": rule.id, "test": t["name"], "ok": not problems,
                            "detail": "; ".join(problems) or f"{got} alerta(s)"})
    return results
