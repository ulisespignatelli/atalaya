"""Red eléctrica para el motor de consecuencias (etapa 2).

El motor usa `pandapower`, que es opcional: el núcleo de Atalaya sigue sin dependencias. La red
se describe de dos maneras:

* `{"builtin": "cigre_mv"}`: una red de prueba estándar que trae pandapower.
* Una descripción propia en JSON (`atalaya.grid/1`): barras, líneas, transformadores y cargas.

Atalaya no carga archivos de pandapower: su formato JSON puede instanciar clases arbitrarias
y una herramienta de seguridad no debe abrir archivos así. La descripción propia es solo datos.
"""

GRID_SCHEMA = "atalaya.grid/1"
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


def _need(spec, key, where):
    if key not in spec:
        raise ProcessError(f"{where}: falta el campo '{key}'")
    return spec[key]


def _num(spec, key, where, default=None):
    v = spec.get(key, default)
    if v is None:
        raise ProcessError(f"{where}: falta el campo '{key}'")
    try:
        return float(v)
    except (TypeError, ValueError):
        raise ProcessError(f"{where}: '{key}' debe ser un número") from None


def check_spec(spec):
    """Valida la descripción propia sin necesitar pandapower. Devuelve la lista de problemas."""
    problems = []
    if not isinstance(spec, dict):
        return ["la red debe ser un objeto JSON"]
    if spec.get("schema") not in (None, GRID_SCHEMA):
        problems.append(f"esquema de red no soportado: {spec.get('schema')!r}")
    buses = {b.get("id") for b in spec.get("buses", []) if isinstance(b, dict)}
    if not buses:
        problems.append("la red no tiene barras")
    if not spec.get("ext_grids"):
        problems.append("la red necesita al menos una conexión a la red externa (ext_grids)")
    names = {}
    for kind, ends in (("ext_grids", ("bus",)), ("trafos", ("hv", "lv")), ("lines", ("from", "to")),
                       ("loads", ("bus",)), ("sgens", ("bus",))):
        for el in spec.get(kind, []):
            if not isinstance(el, dict):
                problems.append(f"{kind}: cada elemento debe ser un objeto")
                continue
            for e in ends:
                if el.get(e) not in buses:
                    problems.append(f"{kind} {el.get('id', '?')}: la barra {el.get(e)!r} no existe")
            if kind != "ext_grids":
                key = (kind[:-1], el.get("id"))
                if not el.get("id"):
                    problems.append(f"{kind}: todo elemento necesita un id")
                elif key in names:
                    problems.append(f"{kind[:-1]} duplicado: {el.get('id')}")
                names[key] = True
    return problems


def build_grid(spec):
    """Devuelve una red de pandapower a partir de la configuración `process.grid`."""
    import pandapower as pp
    import pandapower.networks as pn

    if not isinstance(spec, dict):
        raise ProcessError("process.grid debe ser un objeto")
    if "builtin" in spec:
        name = spec["builtin"]
        if name not in BUILTIN:
            raise ProcessError(f"red de prueba desconocida: {name!r} (disponibles: {', '.join(BUILTIN)})")
        if name == "cigre_mv":
            return pn.create_cigre_network_mv(with_der=False)
        return getattr(pn, name)()
    problems = check_spec(spec)
    if problems:
        raise ProcessError("red inválida: " + "; ".join(problems[:5]))

    net = pp.create_empty_network(name=spec.get("name", "red"), f_hz=float(spec.get("f_hz", 50)))
    idx = {}
    for b in spec["buses"]:
        idx[b["id"]] = pp.create_bus(net, vn_kv=_num(b, "vn_kv", f"barra {b['id']}"), name=b["id"])
    for g in spec["ext_grids"]:
        pp.create_ext_grid(net, idx[g["bus"]], vm_pu=float(g.get("vm_pu", 1.0)),
                           name=g.get("id", "red-externa"))
    for t in spec.get("trafos", []):
        w = f"trafo {t['id']}"
        pp.create_transformer_from_parameters(
            net, idx[t["hv"]], idx[t["lv"]], sn_mva=_num(t, "sn_mva", w),
            vn_hv_kv=_num(t, "vn_hv_kv", w), vn_lv_kv=_num(t, "vn_lv_kv", w),
            vk_percent=_num(t, "vk_percent", w, 10), vkr_percent=_num(t, "vkr_percent", w, 0.5),
            pfe_kw=_num(t, "pfe_kw", w, 0), i0_percent=_num(t, "i0_percent", w, 0), name=t["id"])
    for ln in spec.get("lines", []):
        w = f"línea {ln['id']}"
        pp.create_line_from_parameters(
            net, idx[ln["from"]], idx[ln["to"]], length_km=_num(ln, "length_km", w),
            r_ohm_per_km=_num(ln, "r_ohm_per_km", w), x_ohm_per_km=_num(ln, "x_ohm_per_km", w),
            c_nf_per_km=_num(ln, "c_nf_per_km", w, 0), max_i_ka=_num(ln, "max_i_ka", w), name=ln["id"])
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


def check_process(proc, asset_ids):
    """Valida la sección `process` del modelo sin necesitar pandapower. Lista de problemas."""
    if proc in (None, {}):
        return []
    if not isinstance(proc, dict):
        return ["process debe ser un objeto"]
    problems = []
    if proc.get("kind", "power") != "power":
        problems.append(f"process.kind no soportado: {proc.get('kind')!r} (solo 'power')")
    g = proc.get("grid")
    names = None
    if not isinstance(g, dict):
        problems.append("process.grid falta o no es un objeto")
    elif "builtin" in g:
        if g["builtin"] not in BUILTIN:
            problems.append(f"red de prueba desconocida: {g['builtin']!r}")
    elif "file" in g:
        problems.append("process.grid.file solo se admite al importar (queda incrustada en el modelo)")
    else:
        problems += [f"grid: {p}" for p in check_spec(g)]
        names = {(k[:-1], el.get("id")) for k in ("lines", "trafos", "loads", "sgens")
                 for el in g.get(k, []) if isinstance(el, dict)}
    bindings = proc.get("bindings", [])
    if not isinstance(bindings, list):
        return problems + ["process.bindings debe ser una lista"]
    for b in bindings:
        if not isinstance(b, dict) or "asset" not in b:
            problems.append("cada binding necesita 'asset'")
            continue
        if b["asset"] not in asset_ids:
            problems.append(f"binding: el activo {b['asset']!r} no existe en el modelo")
        trips = b.get("trips")
        if not isinstance(trips, list) or not trips:
            problems.append(f"binding {b['asset']}: 'trips' debe ser una lista no vacía")
            continue
        for t in trips:
            kind, _, key = str(t).partition(":")
            if kind not in TRIPPABLE or not key:
                problems.append(f"binding {b['asset']}: elemento inválido {t!r}")
            elif names is not None and (kind, key) not in names:
                problems.append(f"binding {b['asset']}: el elemento {t!r} no existe en la red")
    for e in proc.get("entries", []):
        if e not in asset_ids:
            problems.append(f"entries: el activo {e!r} no existe en el modelo")
    for k in ("vm_min", "vm_max", "loading_max"):
        v = (proc.get("limits") or {}).get(k)
        if v is not None and not isinstance(v, (int, float)):
            problems.append(f"limits.{k} debe ser un número")
    hops = (proc.get("assumptions") or {}).get("max_hops")
    if hops is not None and (not isinstance(hops, int) or hops < 1):
        problems.append("assumptions.max_hops debe ser un entero positivo")
    return problems
