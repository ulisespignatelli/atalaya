"""Tabla mínima de prefijos MAC (OUI) de fabricantes industriales.

Es deliberadamente chica y de mejor esfuerzo. Para más cobertura usá
`--oui archivo.csv` con líneas `AA:BB:CC,Fabricante`.
"""

BUILTIN_OUI = {
    "00:0E:8C": "Siemens",
    "00:1B:1B": "Siemens",
    "00:00:BC": "Rockwell Automation / Allen-Bradley",
    "00:1D:9C": "Rockwell Automation",
    "00:80:F4": "Schneider Electric (Telemecanique)",
    "00:00:54": "Schneider Electric",
    "00:90:E8": "Moxa",
    "00:A0:45": "Phoenix Contact",
    "00:01:05": "Beckhoff",
    "00:30:DE": "WAGO",
    "00:80:63": "Hirschmann",
}


def load_oui(path):
    table = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "," not in line:
                continue
            prefix, vendor = line.split(",", 1)
            table[prefix.strip().upper()] = vendor.strip()
    return table


def lookup(mac, table):
    if not mac:
        return ""
    return table.get(mac[:8].upper(), "")
