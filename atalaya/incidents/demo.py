"""Datos de ejemplo de la gestión de incidentes para la planta ficticia (etapa 8).

La línea base no tiene alertas, así que no hay incidentes. En el incidente, una persona toma el del equipo
desconocido, anota lo que encontró y lo deja en investigación; el otro (tráfico con una IP pública) queda
sin tomar. Todo pasa por las mismas funciones que usa el CLI.
"""
from . import correlate, manager as mg


def config():
    return {"schema": "atalaya.incidents/1", "policy": {"gap_minutes": 30, "close_high_needs_lead": True},
            "people": [
                {"id": "m.suarez", "name": "M. Suárez", "org": "Operaciones", "roles": ["analyst", "lead"]},
                {"id": "j.paz", "name": "J. Paz", "org": "Mantenimiento", "roles": ["analyst"]},
                {"id": "eng.gomez", "name": "L. Gómez", "org": "Ingeniería", "roles": ["analyst"]}]}


def seed(model, incident):
    mg.import_config(model, config(), 1700000000.0 - 100 * 86400)
    if not incident:
        return
    for c in correlate.cluster(model):
        first = c["alerts"][0]
        if first["src"] == "h-10-10-1-99":
            t = first["ts"] + 400
            mg.take(model, c["id"], "j.paz", t)
            mg.note(model, c["id"], "j.paz", "El equipo no figura en el inventario y escribió en tres PLC; se pidió bloquear su tráfico.", t + 60)
            mg.set_status(model, c["id"], "j.paz", "investigating", t + 120)
