"""Datos de ejemplo del broker para la planta ficticia (etapa 7).

La línea base solo tiene accesos en regla. En el incidente aparece una sesión de un tercero abierta
mientras un equipo desconocido actuaba sobre el mismo PLC, una cuenta sin vencimiento y una sesión que
nadie cerró. Todo pasa por las mismas funciones que usa el CLI, así que el registro de auditoría es real.
"""
import hashlib
import os

from ..demo_traffic import BASE_TS as T0
from . import broker

DAY = 86400.0


def config(incident):
    people = [
        {"id": "m.suarez", "name": "M. Suárez", "org": "Operaciones", "kind": "internal", "roles": ["approver", "requester"]},
        {"id": "j.paz", "name": "J. Paz", "org": "Mantenimiento", "kind": "internal", "roles": ["approver"]},
        {"id": "eng.gomez", "name": "L. Gómez", "org": "Ingeniería", "kind": "internal", "roles": ["requester"]},
        {"id": "proveedor.protec", "name": "Técnico de Protecciones S.A.", "org": "Protecciones S.A.", "kind": "third_party",
         "roles": ["requester"], "expires": T0 + 90 * DAY},
    ]
    if incident:
        people.append({"id": "soporte.plc", "name": "Soporte de PLC", "org": "Fabricante de PLC", "kind": "third_party", "roles": ["requester"]})
    return {"schema": "atalaya.access/1",
            "policy": {"max_minutes": 240, "min_approvals": 1, "critical_approvals": 2, "broker_zone": "DMZ",
                       "methods": ["ssh", "rdp", "vnc", "https", "vpn"], "grace_minutes": 10,
                       "require_work_order_third_party": True},
            "people": people}


def _recording(dirpath, name, text):
    os.makedirs(dirpath, exist_ok=True)
    path = os.path.join(dirpath, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def seed(model, incident, work_dir):
    """Carga personas, política y un historial de accesos en el modelo."""
    broker.import_config(model, config(incident), T0 - 100 * DAY)
    rec = os.path.join(work_dir, "recordings")

    # Un tercero ajusta protecciones de la subestación, con orden de trabajo y doble aprobación.
    t = T0 - DAY - 3600
    r1 = broker.request_access(model, "proveedor.protec", "subestacion", "rdp", "Ajuste de protecciones del interruptor general",
                               T0 - DAY, 120, t, work_order="OT-5512")
    broker.approve(model, r1["id"], "m.suarez", t + 600)
    broker.approve(model, r1["id"], "j.paz", t + 700)
    tok, _ = broker.issue_credential(model, r1["id"], T0 - DAY - 100)
    s1 = broker.start_session(model, r1["id"], tok, T0 - DAY + 60, "203.0.113.20")
    broker.close_session(model, s1["id"], T0 - DAY + 6600, commands=31,
                         recording=_recording(rec, "S-0001.txt", "grabación de ejemplo de la sesión 1\n"))

    # Ingeniería revisa la lógica del alimentador 1.
    t = T0 - 8000
    r2 = broker.request_access(model, "eng.gomez", "plc-1", "https", "Revisión de la lógica del alimentador 1",
                               T0 - 7200, 90, t, work_order="OT-5501")
    broker.approve(model, r2["id"], "m.suarez", t + 100)
    broker.approve(model, r2["id"], "j.paz", t + 200)
    tok, _ = broker.issue_credential(model, r2["id"], T0 - 7250)
    s2 = broker.start_session(model, r2["id"], tok, T0 - 7180, "10.10.1.50")
    broker.close_session(model, s2["id"], T0 - 2100, commands=14, actor="eng.gomez")
    if not incident:
        return

    alerts = [a["ts"] for a in model.detections["alerts"] if a["dst"] == "plc-s7"]
    hit = min(alerts) if alerts else T0 + 73
    # Un tercero con una ventana corta sobre el PLC de filtrado; la sesión queda abierta.
    r3 = broker.request_access(model, "proveedor.protec", "plc-s7", "rdp", "Diagnóstico de una falla intermitente del filtrado",
                               hit - 53, 5, hit - 63, work_order="OT-5520")
    broker.approve(model, r3["id"], "m.suarez", hit - 58)
    broker.approve(model, r3["id"], "j.paz", hit - 55)
    tok, _ = broker.issue_credential(model, r3["id"], hit - 48)
    broker.start_session(model, r3["id"], tok, hit - 33, "203.0.113.25")

    # Una cuenta de tercero sin vencimiento pide acceso; otra solicitud se rechaza.
    r4 = broker.request_access(model, "soporte.plc", "plc-2", "vpn", "Actualización de firmware del PLC de bombeo 2",
                               hit + 3500, 60, hit + 130, work_order="OT-5533")
    r5 = broker.request_access(model, "eng.gomez", "plc-logix", "https", "Ajuste de parámetros de dosificación",
                               hit + 3500, 30, hit + 230)
    broker.deny(model, r5["id"], "m.suarez", "Se reprograma después de revisar el incidente", hit + 3930)
    broker.sweep(model, hit + 4030)
    return r4
