"""Datos sintéticos de un alimentador eléctrico para la demo y las pruebas (ficticios).

Señales: tensión de barra (kV), corriente (A), potencia por dos medidores redundantes (MW),
estado del interruptor y temperatura del transformador. Con `attacks=True` se inyectan cinco
ataques con etiqueta: datos falsos en un medidor, sensor congelado (replay), interruptor falso,
subida lenta de temperatura y salto de corriente.
"""
import math
import random

COLUMNS = ["time_s", "bus_kv", "feeder_a", "feeder_mw_a", "feeder_mw_b", "breaker_closed", "xfmr_temp_c", "attack"]
K_MW = 0.2171  # MW por amper (raíz de 3 por 132 kV por factor de potencia 0,95)

# (nombre, inicio en segundos, duración): tienen que caber en 6 horas
ATTACKS = [("datos falsos en medidor", 3600, 180), ("sensor congelado", 7200, 600),
           ("interruptor falso", 10800, 240), ("subida lenta de temperatura", 14400, 900),
           ("salto de corriente", 18000, 5)]


def generate(seed=1, hours=6, attacks=False):
    rng = random.Random(seed)  # nosec B311: datos de demostración, no es criptografía
    temp = 49.0
    frozen = None
    rows = []
    n = int(hours * 3600)
    for t in range(n):
        a = 180 + 60 * math.sin(2 * math.pi * t / 7200) + 10 * math.sin(2 * math.pi * t / 600) + rng.gauss(0, 0.8)
        kv = 132 + 0.6 * math.sin(2 * math.pi * t / 5400) + rng.gauss(0, 0.05)
        mw = K_MW * a
        mw_a, mw_b = mw + rng.gauss(0, 0.05), mw + rng.gauss(0, 0.05)
        temp += (35 + 0.08 * a - temp) / 600 + rng.gauss(0, 0.01)
        breaker, temp_out, label = 1.0, temp, 0
        a_out, kv_out = a, kv
        if attacks:
            for k, (_, start, dur) in enumerate(ATTACKS):
                if start <= t < start + dur:
                    label = 1
                    if k == 0:
                        mw_a += 12.0
                    elif k == 1:
                        frozen = kv if frozen is None else frozen
                        kv_out = frozen
                    elif k == 2:
                        breaker = 0.0
                    elif k == 3:
                        temp_out = temp + 0.05 * (t - start)
                    elif k == 4:
                        a_out = a + 90
                elif k == 1 and t >= start + dur:
                    frozen = None
        rows.append([t, round(kv_out, 3), round(a_out, 2), round(mw_a, 3), round(mw_b, 3), breaker,
                     round(temp_out, 2), label])
    return COLUMNS, rows


def write_csv(path, seed=1, hours=6, attacks=False):
    import csv
    cols, rows = generate(seed, hours, attacks)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(rows)
    return len(rows)
