"""Red eléctrica para el motor de consecuencias (etapa 2).

El motor usa `pandapower`, que es opcional: el núcleo de Atalaya sigue sin dependencias. La red
se describe de dos maneras:

* `{"builtin": "cigre_mv"}`: una red de prueba estándar que trae pandapower.
* Una descripción propia en JSON (`atalaya.grid/1`): barras, líneas, transformadores y cargas.

Atalaya no carga archivos de pandapower: su formato JSON puede instanciar clases arbitrarias
y una herramienta de seguridad no debe abrir archivos así. La descripción propia es solo datos.
"""

import math

GRID_SCHEMA = "atalaya.grid/1"
MAX_ELEMENTS = 20000      # tope por tipo de elemento: acota memoria y tiempo con archivos hostiles
MAX_ID = 64
TRIPPABLE = ("line", "trafo", "load", "sgen")
BUILTIN = {
    "cigre_mv": "Red de media tensión CIGRE (14 barras)",
    "case9": "IEEE 9 barras",
    "case14": "IEEE 14 barras",
    "example_simple": "Red de ejemplo de pandapower",
}


class ProcessError(ValueError):
    """La descripción del proceso físico es inválida."""


def available():
    """True si pandapower está instalado."""
    try:
        import pandapower  # noqa: F401
        return True
    except ImportError:
        return False


def _num(spec, key, where, default=None, positive=False):
    v = spec.get(key, default)
    if v is None:
        raise ProcessError(f"{where}: falta el campo '{key}'")
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        raise ProcessError(f"{where}: '{key}' debe ser un número finito")
    if positive and v <= 0:
        raise ProcessError(f"{where}: '{key}' debe ser mayor que cero")
    return float(v)


def _ident(v):
    return isinstance(v, str) and 0 < len(v) <= MAX_ID


def check_spec(spec):
    """Valida la descripción propia sin necesitar pandapower. Devuelve la lista de problemas."""
    if not isinstance(spec, dict):
        return ["la red debe ser un objeto JSON"]
    problems = []
    if spec.get("schema") not in (None, GRID_SCHEMA):
        problems.append(f"esquema de red no soportado: {str(spec.get('schema'))[:40]!r}")
    ok_lists = {}
    for kind in ("buses", "ext_grids", "trafos", "lines", "loads", "sgens"):
        v = spec.get(kind, [])
        if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
            problems.append(f"{kind} debe ser una lista de objetos")
            ok_lists[kind] = []
        elif len(v) > MAX_ELEMENTS:
            problems.append(f"{kind}: demasiados elementos (máximo {MAX_ELEMENTS})")
            ok_lists[kind] = []
        else:
            ok_lists[kind] = v
    buses = set()
    for b in ok_lists["buses"]:
        if not _ident(b.get("id")):
            problems.append("toda barra necesita un 'id' de texto")
        elif b["id"] in buses:
            problems.append(f"barra duplicada: {b['id']}")
        else:
            buses.add(b["id"])
    if not buses:
        problems.append("la red no tiene barras")
    if not ok_lists["ext_grids"]:
        problems.append("la red necesita al menos una conexión a la red externa (ext_grids)")
    seen = set()
    for kind, ends in (("ext_grids", ("bus",)), ("trafos", ("hv", "lv")), ("lines", ("from", "to")),
                       ("loads", ("bus",)), ("sgens", ("bus",))):
        for el in ok_lists[kind]:
            label = str(el.get("id", "?"))[:40]
            for e in ends:
                ref = el.get(e)
                if not (isinstance(ref, str) and ref in buses):
                    problems.append(f"{kind} {label}: la barra {str(ref)[:40]!r} no existe")
            if kind == "ext_grids":
                continue
            if not _ident(el.get("id")):
                problems.append(f"{kind}: todo elemento necesita un 'id' de texto")
            elif (kind, el["id"]) in seen:
                problems.append(f"{kind[:-1]} duplicado: {el['id']}")
            else:
                seen.add((kind, el["id"]))
    return problems


def build_grid(spec):
    """Devuelve una red de pandapower a partir de la configuración `process.grid`."""
    import pandapower as pp
    import pandapower.networks as pn

    if not isinstance(spec, dict):
        raise ProcessError("process.grid debe ser un objeto")
    if "builtin" in spec:
        name = spec["builtin"]
        if not isinstance(name, str) or name not in BUILTIN:
            raise ProcessError(f"red de prueba desconocida: {str(name)[:40]!r} (disponibles: {', '.join(BUILTIN)})")
        if name == "cigre_mv":
            return pn.create_cigre_network_mv(with_der=False)
        return getattr(pn, name)()
    problems = check_spec(spec)
    if problems:
        raise ProcessError("red inválida: " + "; ".join(problems[:5]))

    net = pp.create_empty_network(name=spec.get("name", "red"), f_hz=float(spec.get("f_hz", 50)))
    idx = {}
    for b in spec["buses"]:
        idx[b["id"]] = pp.create_bus(net, vn_kv=_num(b, "vn_kv", f"barra {b['id']}", positive=True),
                                     name=b["id"])
    for g in spec["ext_grids"]:
        pp.create_ext_grid(net, idx[g["bus"]], vm_pu=float(g.get("vm_pu", 1.0)),
                           name=g.get("id", "red-externa"))
    for t in spec.get("trafos", []):
        w = f"trafo {t['id']}"
        pp.create_transformer_from_parameters(
            net, idx[t["hv"]], idx[t["lv"]], sn_mva=_num(t, "sn_mva", w, positive=True),
            vn_hv_kv=_num(t, "vn_hv_kv", w, positive=True),
            vn_lv_kv=_num(t, "vn_lv_kv", w, positive=True),
            vk_percent=_num(t, "vk_percent", w, 10, positive=True), vkr_percent=_num(t, "vkr_percent", w, 0.5),
            pfe_kw=_num(t, "pfe_kw", w, 0), i0_percent=_num(t, "i0_percent", w, 0), name=t["id"])
    for ln in spec.get("lines", []):
        w = f"línea {ln['id']}"
        pp.create_line_from_parameters(
            net, idx[ln["from"]], idx[ln["to"]], length_km=_num(ln, "length_km", w, positive=True),
            r_ohm_per_km=_num(ln, "r_ohm_per_km", w), x_ohm_per_km=_num(ln, "x_ohm_per_km", w),
            c_nf_per_km=_num(ln, "c_nf_per_km", w, 0), max_i_ka=_num(ln, "max_i_ka", w, positive=True), name=ln["id"])
    for ld in spec.get("loads", []):
        w = f"carga {ld['id']}"
        pp.create_load(net, idx[ld["bus"]], p_mw=_num(ld, "p_mw", w),
                       q_mvar=_num(ld, "q_mvar", w, 0), name=ld["id"])
    for sg in spec.get("sgens", []):
        w = f"generador {sg['id']}"
        pp.create_sgen(net, idx[sg["bus"]], p_mw=_num(sg, "p_mw", w),
                       q_mvar=_num(sg, "q_mvar", w, 0), name=sg["id"])
    return net


def resolve(net, ref):
    """Convierte 'line:L1' o 'load:3' en (tabla, índice). Lanza ProcessError si no existe."""
    kind, _, key = str(ref).partition(":")
    if kind not in TRIPPABLE or not key:
        raise ProcessError(f"elemento inválido: {ref!r} (use tipo:nombre, con tipo en {', '.join(TRIPPABLE)})")
    table = net[kind]
    names = list(table["name"]) if "name" in table.columns else []
    if key in names:
        return kind, table.index[names.index(key)]
    if key.isdigit() and int(key) in table.index:
        return kind, int(key)
    raise ProcessError(f"el elemento {ref!r} no existe en la red")


def _str_list(v):
    return isinstance(v, list) and len(v) <= MAX_ELEMENTS and all(isinstance(x, str) and x for x in v)


def _finite(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def check_process(proc, asset_ids):
    """Valida la sección `process` del modelo sin necesitar pandapower. Lista de problemas."""
    if proc in (None, {}):
        return []
    if not isinstance(proc, dict):
        return ["process debe ser un objeto"]
    problems = []
    if proc.get("kind", "power") != "power":
        problems.append(f"process.kind no soportado: {str(proc.get('kind'))[:40]!r} (solo 'power')")
    g = proc.get("grid")
    names = None
    if not isinstance(g, dict):
        problems.append("process.grid falta o no es un objeto")
    elif "builtin" in g:
        if not isinstance(g["builtin"], str) or g["builtin"] not in BUILTIN:
            problems.append(f"red de prueba desconocida: {str(g['builtin'])[:40]!r}")
    elif "file" in g:
        problems.append("process.grid.file solo se admite al importar (queda incrustada en el modelo)")
    else:
        problems += [f"grid: {p}" for p in check_spec(g)]
        names = {(k[:-1], el.get("id")) for k in ("lines", "trafos", "loads", "sgens")
                 for el in (g.get(k) if isinstance(g.get(k), list) else [])
                 if isinstance(el, dict) and isinstance(el.get("id"), str)}
    bindings = proc.get("bindings", [])
    if not isinstance(bindings, list) or len(bindings) > MAX_ELEMENTS:
        return problems + ["process.bindings debe ser una lista"]
    for b in bindings:
        if not isinstance(b, dict) or not isinstance(b.get("asset"), str):
            problems.append("cada binding necesita 'asset' (texto)")
            continue
        asset = b["asset"]
        if asset not in asset_ids:
            problems.append(f"binding: el activo {asset[:40]!r} no existe en el modelo")
        trips = b.get("trips")
        if not _str_list(trips) or not trips:
            problems.append(f"binding {asset[:40]}: 'trips' debe ser una lista no vacía de textos")
            continue
        for t in trips:
            kind, _, key = t.partition(":")
            if kind not in TRIPPABLE or not key:
                problems.append(f"binding {asset[:40]}: elemento inválido {t[:40]!r}")
            elif names is not None and (kind, key) not in names:
                problems.append(f"binding {asset[:40]}: el elemento {t[:40]!r} no existe en la red")
    entries = proc.get("entries", [])
    if not _str_list(entries):
        problems.append("entries debe ser una lista de textos")
    else:
        problems += [f"entries: el activo {e[:40]!r} no existe en el modelo" for e in entries
                     if e not in asset_ids]
    limits = proc.get("limits") or {}
    if not isinstance(limits, dict):
        problems.append("limits debe ser un objeto")
    else:
        for k in ("vm_min", "vm_max", "loading_max"):
            if limits.get(k) is not None and not _finite(limits[k]):
                problems.append(f"limits.{k} debe ser un número finito")
    assume = proc.get("assumptions") or {}
    if not isinstance(assume, dict):
        problems.append("assumptions debe ser un objeto")
    else:
        hops = assume.get("max_hops")
        if hops is not None and (isinstance(hops, bool) or not isinstance(hops, int) or not 1 <= hops <= 20):
            problems.append("assumptions.max_hops debe ser un entero entre 1 y 20")
        for k in ("same_zone", "conduits"):
            if k in assume and not isinstance(assume[k], bool):
                problems.append(f"assumptions.{k} debe ser true o false")
    return problems
