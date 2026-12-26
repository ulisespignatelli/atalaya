"""Importa las funciones de la planta (qué necesita cada una para operar y cómo se recupera).

Formato: una lista de funciones, o un objeto `{"functions": [...]}`. Ver docs/ARQUITECTURA.md.
Si una función ya existe en el modelo, se conserva la primera que se cargó.
"""
from ..functions import check_functions, load_records
from ..model import read_json


def import_functions(path, model):
    data = read_json(path)
    if isinstance(data, dict):
        data = data.get("functions")
    warnings = []
    for rec in load_records(data):
        if rec["id"] in model.functions:
            warnings.append(f"la función {rec['id']} ya existe: se conserva la primera")
            continue
        model.functions[rec["id"]] = rec
    flow_keys = {f"{f['src']}>{f['dst']}:{f['port']}" for f in model.flows.values()}
    warnings += [f"funciones: {p}" for p in check_functions(model.functions, set(model.assets), flow_keys)]
    return warnings
