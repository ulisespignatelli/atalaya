"""Interfaz de línea de comandos: python -m atalaya ..."""
import argparse
import json
import sys

from . import __version__
from .capture.oui import BUILTIN_OUI, load_oui
from .capture.pcap import PcapError
from .engines import REGISTRY, SEVERITIES, run_engines
from .importers import (import_architecture, import_assets_csv, import_capture,
                        import_functions, import_otscope_json, import_process,
                        import_rules_csv)
from .model import Model, ModelError
from .render import write_outputs

DEFAULT_MODEL = "atalaya-model.json"


def _load(path, create=False):
    try:
        return Model.load(path)
    except FileNotFoundError:
        if create:
            return Model()
        raise


def _finish(model, path, warnings):
    placed = model.assign_zones()
    model.infer_levels()
    model.save(path)
    for w in warnings:
        print(f"aviso: {w}", file=sys.stderr)
    print(f"Modelo guardado en {path}: {len(model.zones)} zonas, {len(model.assets)} activos, "
          f"{len(model.flows)} flujos" + (f" ({placed} activos ubicados por subred)" if placed else ""))


def cmd_import(args):
    model = _load(args.model, create=True)
    if args.kind == "architecture":
        warnings = import_architecture(args.files[0], model)
    elif args.kind == "assets":
        warnings = import_assets_csv(args.files[0], model)
    elif args.kind == "rules":
        warnings = import_rules_csv(args.files[0], model)
    elif args.kind == "otscope":
        warnings = import_otscope_json(args.files[0], model)
    elif args.kind == "process":
        warnings = import_process(args.files[0], model)
    elif args.kind == "functions":
        warnings = import_functions(args.files[0], model)
    else:
        oui = dict(BUILTIN_OUI)
        if args.oui:
            oui.update(load_oui(args.oui))
        warnings = import_capture(args.files, model, oui)
    _finish(model, args.model, warnings)
    return 0


def cmd_runbook(args):
    from .runbook import build_scenario, render_runbook
    model = Model.load(args.model)
    try:
        scenario = build_scenario(model, zones=args.isolate_zone or [], assets=args.isolate_asset or [],
                                  shutdown=args.shutdown or [], outside=args.outside)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(render_runbook(model, scenario))
    print(f"Runbook guardado en {args.out}: {scenario.label}")
    return 0


def cmd_zone(args):
    model = _load(args.model, create=True)
    model.upsert_zone(args.id, name=args.name, purdue=args.purdue, cidrs=args.cidr or [])
    _finish(model, args.model, [])
    return 0


def cmd_validate(args):
    model = _load(args.model)
    problems = model.validate()
    for p in problems:
        print("ERROR:", p)
    print(f"{len(problems)} problema(s) en {len(model.assets)} activos y {len(model.flows)} flujos")
    return 1 if problems else 0


def cmd_run(args):
    model = _load(args.model)
    for p in model.validate():
        print(f"aviso del modelo: {p}", file=sys.stderr)
    results = run_engines(model, args.engine or None)
    write_outputs(model, results, args.out, args.lang)
    counts = {s: sum(1 for fs in results.values() for f in fs if f.severity == s) for s in SEVERITIES}
    for name, fs in results.items():
        print(f"[{name}] {len(fs)} hallazgo(s)")
        for f in fs:
            print(f"  {f.severity.upper():6} {f.title}: {f.detail[:110]}")
    print(f"\nTotal: {counts}. Informe en {args.out}/report.html")
    if args.fail_on == "none":
        return 0
    limit = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) <= limit for fs in results.values() for f in fs) else 0


def cmd_serve(args):
    try:
        import uvicorn
        from .api import create_app
        model = _load(args.model)
        app = create_app(model, origins=args.cors_origin or None, docs=args.docs)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ImportError:
        print('error: falta uvicorn: instalá el extra con pip install "atalaya[api]"', file=sys.stderr)
        return 2
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("aviso: la API no tiene autenticación; no la expongas fuera de tu equipo sin un proxy "
              "con control de acceso delante", file=sys.stderr)
    print(f"API de solo lectura en http://{args.host}:{args.port}/api/health")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info", server_header=False)
    return 0


def cmd_engines(_args):
    for name, cls in REGISTRY.items():
        print(f"{name:14} {cls.title}")
    return 0


def cmd_demo(args):
    from .demo import build
    build(args.out, args.lang)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="atalaya",
        description="Atalaya: modelo de planta único para seguridad OT. Analiza evidencia ya "
                    "recolectada; no envía tráfico ni escanea redes.")
    p.add_argument("--version", action="version", version=f"atalaya {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("import", help="suma evidencia al modelo")
    i.add_argument("kind", choices=["architecture", "assets", "rules", "otscope", "process", "functions", "capture"])
    i.add_argument("files", nargs="+")
    i.add_argument("-m", "--model", default=DEFAULT_MODEL)
    i.add_argument("--oui", help="CSV extra de prefijos MAC (solo para capture)")
    i.set_defaults(func=cmd_import)

    z = sub.add_parser("zone", help="crea o completa una zona (por ejemplo con su subred)")
    z.add_argument("id")
    z.add_argument("--name")
    z.add_argument("--purdue", help='por ejemplo "Nivel 2" o "Niveles 0-1"')
    z.add_argument("--cidr", action="append", help="subred de la zona (se puede repetir)")
    z.add_argument("-m", "--model", default=DEFAULT_MODEL)
    z.set_defaults(func=cmd_zone)

    v = sub.add_parser("validate", help="revisa la consistencia del modelo")
    v.add_argument("-m", "--model", default=DEFAULT_MODEL)
    v.set_defaults(func=cmd_validate)

    r = sub.add_parser("run", help="ejecuta los motores y genera el informe")
    r.add_argument("-m", "--model", default=DEFAULT_MODEL)
    r.add_argument("-e", "--engine", action="append", help="motor a ejecutar (por defecto todos)")
    r.add_argument("-o", "--out", default="atalaya-out")
    r.add_argument("--lang", choices=["es", "en"], default="es")
    r.add_argument("--fail-on", choices=["high", "medium", "low", "info", "none"], default="high",
                   help="código de salida 1 si hay hallazgos de esta severidad o mayor")
    r.set_defaults(func=cmd_run)

    b = sub.add_parser("runbook", help="genera un runbook de contención en Markdown")
    b.add_argument("-m", "--model", default=DEFAULT_MODEL)
    b.add_argument("--outside", action="store_true", help="aislar IT, terceros y exterior")
    b.add_argument("--isolate-zone", action="append", metavar="ZONA", help="aislar una zona (repetible)")
    b.add_argument("--isolate-asset", action="append", metavar="ACTIVO", help="aislar un equipo (repetible)")
    b.add_argument("--shutdown", action="append", metavar="ACTIVO", help="apagar un equipo (repetible)")
    b.add_argument("-o", "--out", default="runbook.md")
    b.set_defaults(func=cmd_runbook)

    sv = sub.add_parser("serve", help="levanta la API de solo lectura para el frontend")
    sv.add_argument("-m", "--model", default=DEFAULT_MODEL)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--cors-origin", action="append", metavar="URL",
                    help="origen del frontend permitido (repetible; por defecto http://localhost:5173)")
    sv.add_argument("--docs", action="store_true", help="habilita /docs (solo para desarrollo)")
    sv.set_defaults(func=cmd_serve)

    sub.add_parser("engines", help="lista los motores disponibles").set_defaults(func=cmd_engines)

    d = sub.add_parser("demo", help="genera una planta ficticia con tráfico sintético")
    d.add_argument("-o", "--out", default="atalaya-demo")
    d.add_argument("--lang", choices=["es", "en"], default="es")
    d.set_defaults(func=cmd_demo)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (ModelError, PcapError, OSError, KeyError, RecursionError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
