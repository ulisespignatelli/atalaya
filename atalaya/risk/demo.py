"""Datos de ejemplo del índice de riesgo (etapa 9): política con un costo ficticio y fotos anteriores."""
from . import manager as mg

DAY = 86400.0


def config():
    return {"schema": "atalaya.risk/1", "policy": {"cost_per_mwh": 120, "currency": "USD", "restore_hours": 8}}


def seed(model):
    mg.import_config(model, config())


def seed_history(model, info, now):
    """Dos fotos anteriores, a 30 y 7 días, con el índice de la línea base y una etiqueta."""
    mg.snapshot(model, info, now - 30 * DAY, "m.suarez", "Línea base del mes pasado")
    mg.snapshot(model, info, now - 7 * DAY, "m.suarez", "Revisión semanal")
