"""Importa el proceso físico: la red eléctrica y qué activo opera cada elemento.

Formato (ver docs/ARQUITECTURA.md): un objeto con `grid`, `bindings` y, opcionalmente,
`limits`, `assumptions` y `entries`. `grid` puede ser `{"builtin": "cigre_mv"}`, una red
propia en línea (`atalaya.grid/1`) o `{"file": "red.json"}`, que se lee y se incrusta en el modelo
para que quede autocontenido.
"""
import os

from ..grid import check_process
from ..model import ModelError, read_json


def import_process(path, model):
    proc = read_json(path)
    if not isinstance(proc, dict):
        raise ModelError("el archivo de proceso debe ser un objeto JSON")
    g = proc.get("grid")
    if isinstance(g, dict) and "file" in g:
        gpath = os.path.join(os.path.dirname(os.path.abspath(path)), str(g["file"]))
        try:
            proc["grid"] = read_json(gpath)
        except OSError as exc:
            raise ModelError(f"no se pudo leer la red {g['file']!r}: {exc}") from exc
    model.process = proc
    return [f"proceso: {p}" for p in check_process(proc, set(model.assets))]
