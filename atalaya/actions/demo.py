"""Datos de ejemplo del marco de acciones para la planta ficticia (etapa 7b).

La línea base tiene un historial ordenado: una acción crítica con doble aprobación que se ejecuta y se
revierte, una que solo se recomienda y la hace una persona a mano, y una automática de riesgo bajo. En el
incidente quedan además propuestas en curso sobre lo que pasó: bloquear el tráfico del equipo desconocido,
revocar el acceso del tercero que dejó la sesión abierta, un aislamiento que se rechaza por su costo y una
propuesta que venció. Todo pasa por las mismas funciones que usa el CLI.
"""
from ..demo_traffic import BASE_TS as T0
from . import manager as mg


def config():
    return {"schema": "atalaya.actions/1",
            "policy": {"mode": "lab", "min_approvals": 1, "critical_approvals": 2, "critical_zones": ["CTRL", "SUBE"],
                       "expire_minutes": 60, "max_per_hour": 3,
                       "autonomy": {"default": "approve", "zones": {"EMP": "automatic", "<exterior>": "automatic", "SUBE": "recommend"}}},
            "people": [
                {"id": "m.suarez", "name": "M. Suárez", "org": "Operaciones", "kind": "internal", "roles": ["approver", "requester"]},
                {"id": "j.paz", "name": "J. Paz", "org": "Mantenimiento", "kind": "internal", "roles": ["approver"]},
                {"id": "eng.gomez", "name": "L. Gómez", "org": "Ingeniería", "kind": "internal", "roles": ["requester"]}]}


def seed(model, incident):
    mg.import_config(model, config(), T0 - 100 * 86400)
    # 1) Acción crítica con doble aprobación: se ejecuta (laboratorio) y después se revierte.
    a1 = mg.propose(model, "eng.gomez", "block_flow", {"flow": "gateway>plc-1:502"},
                    "Probar el bloqueo del flujo de la pasarela al PLC de bombeo 1", T0 - 5400)
    mg.approve(model, a1["id"], "m.suarez", T0 - 5300)
    mg.approve(model, a1["id"], "j.paz", T0 - 5200)
    mg.execute(model, a1["id"], "m.suarez", T0 - 4800)
    if incident:
        # Una propuesta que nadie resolvió: vence sola.
        mg.propose(model, "eng.gomez", "isolate", {"zones": ["DMZ"]}, "Aislar la DMZ para revisar la pasarela de datos", T0 - 4000)
    mg.rollback(model, a1["id"], "j.paz", "Se termina la prueba y se restablece el flujo", T0 - 3000)
    # 2) Zona en nivel "recomendar": Atalaya mide y sugiere, una persona lo hace a mano.
    a2 = mg.propose(model, "eng.gomez", "isolate", {"zones": ["SUBE"]}, "Aislar la subestación durante la ventana de mantenimiento", T0 - 2500)
    mg.mark_done(model, a2["id"], "m.suarez", "Se hizo en el firewall de la subestación y se verificó con operación", T0 - 1200)
    # 3) Riesgo bajo y zona en nivel automático: se ejecuta sola.
    mg.propose(model, "eng.gomez", "isolate", {"outside": True}, "Cortar el tráfico desde IT, terceros y exterior hacia la planta", T0 - 600)
    if not incident:
        return
    alerts = [a["ts"] for a in model.detections["alerts"] if a["dst"] == "plc-s7"]
    hit = min(alerts) if alerts else T0 + 73
    a4 = mg.propose(model, "eng.gomez", "block_flow", {"flow": "h-10-10-1-99>plc-2:502"},
                    "Bloquear el tráfico Modbus del equipo desconocido hacia el PLC de bombeo 2", hit + 200)
    mg.approve(model, a4["id"], "m.suarez", hit + 220)
    a5 = mg.propose(model, "eng.gomez", "isolate", {"zones": ["CTRL"]}, "Aislar la zona de control por completo", hit + 250)
    a6 = mg.propose(model, "eng.gomez", "revoke_access", {"request": "AR-0003"},
                    "Cortar la sesión del tercero que quedó abierta durante las alertas", hit + 300)
    mg.approve(model, a6["id"], "m.suarez", hit + 320)
    mg.reject(model, a5["id"], "j.paz", "Detendría el bombeo y la dosificación: se descarta", hit + 400)
    mg.sweep(model, hit + 1500)
