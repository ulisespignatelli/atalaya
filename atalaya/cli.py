"""Interfaz de línea de comandos: python -m atalaya ..."""
import argparse
import json
import os
import sys

from . import __version__
from .capture.oui import BUILTIN_OUI, load_oui
from .capture.pcap import PcapError
from .engines import REGISTRY, SEVERITIES, run_engines
from .importers import (import_architecture, import_assets_csv, import_capture,
                        import_functions, import_otscope_json, import_process,
                        import_rules_csv)
from .model import Model, ModelError, read_json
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


def _rules_dir(arg):
    import os
    return arg or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")


def cmd_detect(args):
    from .detect import load_rules, run_rules
    from .detect.store import normalize
    model = _load(args.model)
    rules = load_rules(_rules_dir(args.rules))
    try:
        result = run_rules(rules, args.captures, model)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    model.detections = normalize(result)
    model.save(args.model)
    by_rule = {}
    for a in result["alerts"]:
        by_rule.setdefault(a["rule"], []).append(a)
    print(f"{len(rules)} regla(s) sobre {result['events']} evento(s) de {len(args.captures)} captura(s)")
    for r in rules:
        al = by_rule.get(r.id, [])
        hosts = sorted({a["src_ip"] for a in al})
        print(f"  {r.severity.upper():6} {r.id}: {len(al)} alerta(s)" + (f" desde {', '.join(hosts[:4])}" if hosts else ""))
    print(f"Detecciones guardadas en {args.model}. Corré 'atalaya run' para verlas como hallazgos.")
    return 0


def cmd_rules(args):
    from .detect import RuleError, load_rules, run_rule_tests
    directory = _rules_dir(args.dir)
    try:
        rules = load_rules(directory)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.action == "validate":
        for r in rules:
            print(f"  {r.severity.upper():6} {r.id}: {r.title}")
        print(f"{len(rules)} regla(s) válidas")
        return 0
    results = run_rule_tests(rules, directory)
    for r in results:
        print(f"  {'OK  ' if r['ok'] else 'FALLA'} {r['rule']} | {r['test']} | {r['detail']}")
    bad = sum(1 for r in results if not r["ok"])
    print(f"{len(results) - bad} de {len(results)} prueba(s) correctas")
    return 1 if bad else 0


def _series_opts(args):
    return {"time_col": args.time_col, "time_format": args.time_format, "step": args.step}


def cmd_physics(args):
    from .process import learn_invariants, load_invariants, run_invariants
    from .process.store import normalize
    try:
        if args.action != "detect" and len(args.target) != 1:
            print("error: este comando recibe un solo archivo", file=sys.stderr)
            return 2
        if args.action == "validate":
            invs = load_invariants(args.target[0])
            for i in invs:
                print(f"  {i.severity.upper():6} {i.id} ({i.type}): {i.title}")
            print(f"{len(invs)} invariante(s) válidas")
            return 0
        if args.action == "learn":
            if not args.out:
                print("error: indicá el archivo de salida con -o", file=sys.stderr)
                return 2
            doc = learn_invariants(args.target[0], asset=args.asset or "", margin=args.margin,
                                   exclude=tuple(args.exclude or ()), **_series_opts(args))
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2, ensure_ascii=False)
            print(f"{len(doc['invariants'])} invariante(s) propuestas en {args.out}.")
            print("Revisalas antes de usarlas: se aprendieron de datos que se suponen normales.")
            return 0
        if not args.invariants:
            print("error: indicá las invariantes con -i", file=sys.stderr)
            return 2
        invs = load_invariants(args.invariants)
        paths = args.target
        result = run_invariants(invs, paths, label_col=args.label, **_series_opts(args))
    except ValueError as exc:  # ModelError también es ValueError
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc.strerror or exc}", file=sys.stderr)
        return 2
    model = _load(args.model, create=True)
    model.physical = normalize(result)
    model.save(args.model)
    by = {}
    for a in result["alerts"]:
        by.setdefault(a["invariant"], []).append(a)
    print(f"{len(invs)} invariante(s) sobre {result['rows']} fila(s) de {len(paths)} archivo(s)")
    for i in invs:
        al = by.get(i.id, [])
        print(f"  {i.severity.upper():6} {i.id}: {len(al)} episodio(s)")
    ev = result["evaluation"]
    if ev:
        ttd = f"{ev['mean_ttd_s']:.1f} s" if ev["mean_ttd_s"] is not None else "—"
        print(f"Con etiquetas: {ev['detected']} de {ev['attacks']} ataque(s) detectados, tiempo medio hasta detectar {ttd}, "
              f"{ev['false_episodes']} episodio(s) sin ataque.")
    print(f"Guardado en {args.model}. Corré 'atalaya run' para verlo como hallazgos.")
    return 0


def cmd_coverage(args):
    from .coverage import TECHNIQUES
    from .engines import run_engines
    model = _load(args.model)
    found = run_engines(model, ["coverage"])["coverage"]
    extra = getattr(found, "extra", None)
    if not extra:
        print("No hay equipos para evaluar: importá una arquitectura o una captura primero.")
        return 0
    s = extra["summary"]
    print(f"Cobertura: {s['covered']} de {s['expected']} técnicas esperadas ({s['pct']} %) en {s['assets']} equipos, "
          f"con {s['rules']} regla(s) y {s['invariants']} invariante(s).")
    if extra["impact_source"] != "consequence":
        print("Aviso: sin pandapower el impacto se estima sin simular la red eléctrica.")
    if s["blind"]:
        print("Sin tráfico observado (una regla de red no los ve): " + ", ".join(s["blind"]))
    if s["untagged"]:
        print("Detectores sin técnica ATT&CK en 'refs' (no cuentan para la cobertura): " + ", ".join(s["untagged"][:8]))
    print(f"\n{'PRIORIDAD':>9}  {'COBERT.':>7}  {'MW':>5}  EQUIPO / HUECOS")
    rows = extra["assets"][: args.top] if args.top else extra["assets"]
    for x in rows:
        mw = f"{x['impact_mw']:g}" if x["impact_mw"] is not None else "—"
        gaps = ", ".join(x["gaps"]) or "sin huecos"
        print(f"{x['priority']:>9}  {x['coverage_pct']:>6}%  {mw:>5}  {x['id']} ({x['type']}): {gaps}")
    if args.write_rules:
        os.makedirs(args.write_rules, exist_ok=True)
        written = skipped = 0
        for x in rows:
            for sg in x["suggestions"]:
                rule = sg["rule"]
                if not rule:
                    continue
                path = os.path.join(args.write_rules, rule["id"] + ".rule.json")
                try:
                    with open(path, "x", encoding="utf-8") as f:
                        json.dump(rule, f, indent=2, ensure_ascii=False)
                        f.write("\n")
                    written += 1
                except FileExistsError:
                    skipped += 1
        print(f"\n{written} esqueleto(s) de regla escritos en {args.write_rules}" + (f" ({skipped} ya existían)" if skipped else "") + ".")
        print("Son un punto de partida: agregales pruebas contra capturas antes de usarlos (atalaya rules test).")
    return 0


def _when(text, now):
    """Fecha ISO 8601 (sin zona se toma como UTC) o 'now'."""
    import datetime
    if text in (None, "", "now"):
        return now
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"fecha inválida: {text[:40]!r} (usá 2027-01-15T09:00 o 'now')") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def _fmt(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def cmd_access(args):
    import time
    from . import access
    from .access import analyze as access_analyze
    model = _load(args.model)
    now, act = time.time(), args.action
    save = True
    if act == "import":
        n = access.import_config(model, read_json(args.config), now)
        print(f"{n} persona(s) y la política cargadas desde {args.config}.")
    elif act == "request":
        r = access.request_access(model, args.requester, args.target, args.method, args.reason,
                                  _when(args.start, now), args.minutes, now, work_order=args.work_order or "")
        print(f"Solicitud {r['id']}: {r['target']} por {r['method']}, de {_fmt(r['start'])} a {_fmt(r['end'])}. "
              f"Necesita {r['required']} aprobación(es) de personas distintas a quien la pidió.")
    elif act == "approve":
        r = access.approve(model, args.id, args.by, now)
        print(f"{r['id']}: {len(r['approvals'])} de {r['required']} aprobación(es)" + (". Aprobada." if r["status"] == "approved" else "."))
    elif act == "deny":
        access.deny(model, args.id, args.by, args.reason, now)
        print(f"{args.id} rechazada.")
    elif act == "issue":
        token, exp = access.issue_credential(model, args.id, now)
        print(f"Credencial de un solo uso para {args.id}, vale hasta {_fmt(exp)}.")
        print("Se muestra UNA vez y no queda guardada (solo su hash). Entregala por un canal seguro:")
        print(token)
    elif act == "start":
        token = sys.stdin.readline().strip() if args.token_stdin else os.environ.get("ATALAYA_ACCESS_TOKEN", "")
        if not token:
            print("error: dame el token por la variable ATALAYA_ACCESS_TOKEN o con --token-stdin (nunca como argumento)", file=sys.stderr)
            return 2
        try:
            sess = access.start_session(model, args.id, token, now, args.source_ip or "")
        except access.AccessError:
            model.save(args.model)  # el intento fallido queda en el registro
            raise
        print(f"Sesión {sess['id']} iniciada para {args.id}.")
    elif act == "close":
        s = access.close_session(model, args.id, now, recording=args.recording, commands=args.commands, actor=args.by or "broker")
        print(f"Sesión {s['id']} cerrada" + (f" (grabación {s['recording_sha256'][:12]}…)." if s["recording_sha256"] else " sin grabación registrada."))
    elif act == "revoke":
        access.revoke(model, args.id, args.by, args.reason, now)
        print(f"{args.id} revocada: la credencial y las sesiones activas quedaron anuladas.")
    elif act == "sweep":
        e, o = access.sweep(model, now)
        print(f"{e} solicitud(es) vencida(s); {o} sesión(es) activa(s) fuera de su ventana.")
    elif act == "verify":
        save = False
        ra = model.remote_access
        problems = access.verify(ra["events"])
        head = ra["events"][-1]["hash"] if ra["events"] else "-"
        print(f"{len(ra['events'])} evento(s). Hash final: {head}")
        for _k, t in problems:
            print(f"  PROBLEMA: {t}")
        print("Registro íntegro." if not problems else f"{len(problems)} problema(s) en el registro.")
        print("Anotá el hash final en otro lugar para poder comprobar más adelante que no se reescribió todo.")
        return 1 if problems else 0
    else:  # list
        save = False
        problems, extra = access_analyze(model)
        s = extra["summary"]
        print(f"{s['requests']} solicitud(es): {s['pending']} pendiente(s), {s['approved']} aprobada(s), {s['completed']} completada(s), "
              f"{s['denied']} rechazada(s), {s['expired']} vencida(s), {s['revoked']} revocada(s); {s['active']} sesión(es) activa(s).")
        for r in extra["requests"][: args.top or 20]:
            print(f"  {r['id']}  {r['status']:<9} {r['requester']} -> {r['target']} ({r['method']}) {_fmt(r['start'])}, {len(r['approvals'])}/{r['required']} aprob.")
        for p in problems:
            print(f"  {p['severity'].upper():<6} {p['title']}")
    if save:
        model.save(args.model)
    return 0


def cmd_actions(args):
    import time
    from . import actions
    from .actions.analyze import analyze as actions_analyze
    model = _load(args.model)
    now, act = time.time(), args.action
    save = True
    if act == "import":
        n = actions.import_config(model, read_json(args.config), now)
        print(f"{n} persona(s) y la política de acciones cargadas desde {args.config}.")
    elif act == "propose":
        params = {"isolate": {"zones": args.zone or [], "assets": args.asset or [], "outside": args.outside},
                  "block_flow": {"flow": args.flow or ""}, "revoke_access": {"request": args.request or ""}}[args.type]
        a = actions.propose(model, args.by, args.type, params, args.reason, now)
        sim = a["sim"]
        cost = ("no se pudo medir (no hay funciones declaradas): se trata como riesgo alto" if not sim["measured"]
                else f"{len(sim['lost'])} función(es) perdida(s), {len(sim['degraded'])} degradada(s)")
        print(f"{a['id']}: {a['title']}. Riesgo {sim['risk']} ({cost}); {len(sim['cut_flows'])} flujo(s) afectado(s).")
        print({"recommended": "Nivel recomendar: una persona la hace a mano y la registra con 'actions done'.",
               "pending": f"Necesita {a['required']} aprobación(es) de personas distintas a quien la propuso.",
               "executed": "Nivel automático y riesgo bajo: se ejecutó sola (modo laboratorio)."}.get(a["status"], a["status"]))
    elif act == "approve":
        a = actions.approve(model, args.id, args.by, now)
        print(f"{a['id']}: {len(a['approvals'])} de {a['required']} aprobación(es)" + (". Aprobada: se puede ejecutar." if a["status"] == "approved" else "."))
    elif act == "reject":
        actions.reject(model, args.id, args.by, args.reason, now)
        print(f"{args.id} rechazada.")
    elif act == "execute":
        a = actions.execute(model, args.id, args.by, now)
        print(f"{a['id']} ejecutada en modo {a['executed']['mode']}: se registró el cambio ({len(a['executed']['change'])}) y no se tocó ningún equipo.")
    elif act == "rollback":
        actions.rollback(model, args.id, args.by, args.reason, now)
        print(f"{args.id} revertida.")
    elif act == "done":
        actions.mark_done(model, args.id, args.by, args.note, now)
        print(f"{args.id} registrada como hecha a mano.")
    elif act in ("freeze", "thaw"):
        (actions.freeze if act == "freeze" else actions.thaw)(model, args.by, args.reason, now)
        print("Interruptor general activado: no se ejecuta nada." if act == "freeze" else "Interruptor general levantado.")
    elif act == "sweep":
        print(f"{actions.sweep(model, now)} acción(es) vencida(s).")
    elif act == "verify":
        save = False
        from .access import audit
        ev = model.actions["events"]
        problems = audit.verify(ev)
        print(f"{len(ev)} evento(s). Hash final: {audit.head(ev)}")
        for _k, t in problems:
            print(f"  PROBLEMA: {t}")
        print("Registro íntegro." if not problems else f"{len(problems)} problema(s) en el registro.")
        return 1 if problems else 0
    else:  # list, suggest
        save = False
        prior = run_engines(model, ["segmentation"]) if act == "suggest" else None
        problems, extra = actions_analyze(model, prior)
        if act == "suggest":
            print(f"{len(extra['suggestions'])} acción(es) sugerida(s) para cerrar hallazgos de segmentación (de menor a mayor costo):")
            for g in extra["suggestions"]:
                cost = "sin medir" if not g["measured"] else f"pierde {len(g['lost'])}, degrada {len(g['degraded'])}"
                print(f"  bloquear {g['flow']}  riesgo {g['risk']} ({cost})  nivel {g['level']}  por {g['finding']}")
        else:
            s = extra["summary"]
            print(f"{s['actions']} acción(es): {s['pending']} pendiente(s), {s['approved']} aprobada(s), {s['executed']} ejecutada(s), "
                  f"{s['rolled_back']} revertida(s), {s['recommended']} recomendada(s), {s['rejected']} rechazada(s), {s['expired']} vencida(s).")
            for r in extra["actions"][: args.top or 20]:
                print(f"  {r['id']}  {r['status']:<12} riesgo {r['risk']:<7} nivel {r['level']:<9} {r['title']}  {len(r['approvals'])}/{r['required']} aprob.")
            for p in problems:
                print(f"  {p['severity'].upper():<6} {p['title']}")
    if save:
        model.save(args.model)
    return 0


def cmd_incidents(args):
    import time
    from . import incidents
    from .incidents import report
    model = _load(args.model)
    now, act = time.time(), args.action
    save = True

    def rows():
        return run_engines(model, ["incidents"])["incidents"].extra["incidents"] if model.detections["alerts"] or model.incidents["cases"] else []
    if act == "import":
        n = incidents.import_config(model, read_json(args.config), now)
        print(f"{n} persona(s) y la política de incidentes cargadas desde {args.config}.")
    elif act == "take":
        incidents.take(model, args.id, args.by, now, args.assign)
        print(f"{args.id} tomado por {args.assign or args.by}.")
    elif act == "note":
        incidents.note(model, args.id, args.by, args.text, now)
        print(f"Nota agregada a {args.id}.")
    elif act == "status":
        incidents.set_status(model, args.id, args.by, args.state, now)
        print(f"{args.id}: {args.state}.")
    elif act == "close":
        incidents.close(model, args.id, args.by, args.resolution, args.text, now)
        print(f"{args.id} cerrado ({args.resolution}).")
    elif act == "reopen":
        incidents.reopen(model, args.id, args.by, args.reason, now)
        print(f"{args.id} reabierto.")
    elif act == "verify":
        save = False
        from .access import audit
        ev = model.incidents["events"]
        problems = audit.verify(ev)
        print(f"{len(ev)} evento(s). Hash final: {audit.head(ev)}")
        for _k, t in problems:
            print(f"  PROBLEMA: {t}")
        print("Registro íntegro." if not problems else f"{len(problems)} problema(s) en el registro.")
        return 1 if problems else 0
    elif act == "show":
        save = False
        row = next((r for r in rows() if r["id"] == args.id), None)
        if row is None:
            raise ValueError(f"no existe el incidente {args.id[:40]}")
        print(report.render(row, model.meta.get("name", "")))
    elif act == "report":
        save = False
        row = next((r for r in rows() if r["id"] == args.id), None)
        if row is None:
            raise ValueError(f"no existe el incidente {args.id[:40]}")
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report.render(row, model.meta.get("name", "")))
        print(f"Ficha de {args.id} escrita en {args.out}")
    else:  # list
        save = False
        rs = rows()
        print(f"{len(rs)} incidente(s):")
        for r in rs[: args.top or 30]:
            imp = f", daño posible {r['impact']['unserved_mw']:g} MW" if r["impact"] and r["impact"]["unserved_mw"] else ""
            print(f"  {r['id']}  {r['severity']:<6} {r['state_es']:<28} {', '.join(r['actors']) or '?'} -> {', '.join(r['targets'][:3])}  "
                  f"{r['alerts']} alerta(s){imp}")
    if save:
        model.save(args.model)
    return 0


def cmd_risk(args):
    import time
    from . import risk
    from .risk import report
    model = _load(args.model)
    act, save = args.action, False
    if act == "import":
        risk.import_config(model, read_json(args.config))
        print(f"Política de riesgo cargada desde {args.config}.")
        save = True
    else:
        info = run_engines(model, ["risk"])["risk"].extra
        if info is None:
            raise ValueError("el modelo no tiene activos: no hay nada que calcular")
        name = model.meta.get("name", "")
        if act == "snapshot":
            snap = risk.snapshot(model, info, time.time(), args.by or "", args.label or "")
            print(f"Foto guardada: índice {snap['index']:g} ({info['level_es']}).")
            save = True
        elif act == "report":
            body = report.executive(info, name) if args.audience == "exec" else report.technical(info, name)
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(body)
            print(f"Informe {'gerencial' if args.audience == 'exec' else 'técnico'} escrito en {args.out}")
        elif act == "history":
            for s in info["trend"]["series"]:
                print(f"  {s['index']:>5g}  {s['label']}")
            print(f"Ahora: {info['index']:g} ({info['level_es']})")
        else:  # show
            print(f"Índice de riesgo OT: {info['index']:g} de 100 ({info['level_es']})")
            d = info["trend"]["delta"]
            if d is not None:
                print(f"  Respecto de la última foto: {d:+g}")
            for c in info["components"]:
                print(f"  {c['name']:<26} {c['value']:>5g} x {c['weight']:g} = {c['points']:g}")
            if info["weakest_link"]["applies"]:
                print(f"  (el eslabón más débil, {info['weakest_link']['name']}, fija un piso de {info['weakest_link']['floor']:g})")
            if info["cost"]:
                c = info["cost"]
                print(f"  Pérdida posible simulada: {c['amount']:,.0f} {c['currency']} ({c['mw']:g} MW x {c['hours']:g} h)")
            for i, w in enumerate(info["plan"][:5], 1):
                print(f"  Paso {i}: {w['title']} -> índice {w['index_after']:g}")
    if save:
        model.save(args.model)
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

    dt = sub.add_parser("detect", help="aplica reglas de detección a capturas y guarda las alertas en el modelo")
    dt.add_argument("captures", nargs="+", help="capturas PCAP/PCAPNG")
    dt.add_argument("-m", "--model", default=DEFAULT_MODEL)
    dt.add_argument("-r", "--rules", help="carpeta con *.rule.json (por defecto, las reglas incluidas)")
    dt.set_defaults(func=cmd_detect)

    ru = sub.add_parser("rules", help="valida o prueba las reglas de detección")
    ru.add_argument("action", choices=["validate", "test"])
    ru.add_argument("dir", nargs="?", help="carpeta con *.rule.json (por defecto, las reglas incluidas)")
    ru.set_defaults(func=cmd_rules)

    ph = sub.add_parser("physics", help="invariantes físicas sobre series de tiempo (validate, learn, detect)")
    ph.add_argument("action", choices=["validate", "learn", "detect"])
    ph.add_argument("target", nargs="+", help="validate: archivo de invariantes; learn: CSV normal; detect: CSV(s)")
    ph.add_argument("-m", "--model", default=DEFAULT_MODEL)
    ph.add_argument("-i", "--invariants", help="archivo de invariantes (detect)")
    ph.add_argument("-o", "--out", help="archivo de salida (learn)")
    ph.add_argument("--time-col", help="columna de tiempo (número o fecha ISO); sin ella se usa --step")
    ph.add_argument("--time-format", help="formato strptime si la fecha no es ISO, por ejemplo '%%d/%%m/%%y %%H'")
    ph.add_argument("--step", type=float, default=1.0, help="segundos entre filas si no hay columna de tiempo")
    ph.add_argument("--label", help="columna de etiqueta (distinto de 0 = ataque) para medir la detección")
    ph.add_argument("--margin", type=float, default=0.1, help="margen sobre lo visto al aprender (0.1 = 10%%)")
    ph.add_argument("--asset", help="equipo al que se atribuyen las invariantes aprendidas")
    ph.add_argument("--exclude", nargs="*", help="columnas a ignorar al aprender (por ejemplo la etiqueta)")
    ph.set_defaults(func=cmd_physics)

    cv = sub.add_parser("coverage", help="qué daño posible no tiene detección que lo vigile")
    cv.add_argument("-m", "--model", default=DEFAULT_MODEL)
    cv.add_argument("--top", type=int, default=0, help="mostrar solo los N equipos de mayor prioridad")
    cv.add_argument("--write-rules", metavar="DIR", help="escribir esqueletos de reglas para los huecos de los equipos mostrados")
    cv.set_defaults(func=cmd_coverage)

    ac = sub.add_parser("access", help="broker de acceso remoto: solicitar, aprobar, emitir credencial, auditar")
    acs = ac.add_subparsers(dest="action", required=True)

    def _acc(name, help_, *opts):
        q = acs.add_parser(name, help=help_)
        q.add_argument("-m", "--model", default=DEFAULT_MODEL)
        for o in opts:
            q.add_argument(*o[0], **o[1])
        q.set_defaults(func=cmd_access)
        return q
    A = lambda *n, **k: (n, k)  # noqa: E731
    _acc("import", "carga personas y política desde un archivo atalaya.access/1", A("config"))
    _acc("request", "pide un acceso a un equipo", A("--requester", required=True), A("--target", required=True),
         A("--method", required=True), A("--reason", required=True), A("--minutes", type=int, required=True),
         A("--start", default="now", help="inicio ISO 8601 (UTC si no lleva zona) o 'now'"), A("--work-order", default=""))
    _acc("approve", "aprueba una solicitud", A("id"), A("--by", required=True))
    _acc("deny", "rechaza una solicitud", A("id"), A("--by", required=True), A("--reason", default=""))
    _acc("issue", "emite la credencial de un solo uso de una solicitud aprobada", A("id"))
    _acc("start", "registra el inicio de la sesión con su token (ATALAYA_ACCESS_TOKEN o --token-stdin)", A("id"),
         A("--token-stdin", action="store_true"), A("--source-ip", default=""))
    _acc("close", "cierra una sesión", A("id"), A("--recording", metavar="ARCHIVO", help="archivo de la grabación (se guarda su hash SHA-256)"),
         A("--commands", type=int), A("--by"))
    _acc("revoke", "corta un acceso y anula su credencial", A("id"), A("--by", required=True), A("--reason", default=""))
    _acc("sweep", "vence lo que pasó de su ventana y marca la hora en el registro")
    _acc("verify", "comprueba que el registro de auditoría no fue alterado")
    _acc("list", "lista solicitudes y problemas", A("--top", type=int, default=0))

    ak = sub.add_parser("actions", help="marco de acciones: proponer, aprobar, ejecutar (modo laboratorio) y revertir contenciones")
    aks = ak.add_subparsers(dest="action", required=True)

    def _act(name, help_, *opts):
        q = aks.add_parser(name, help=help_)
        q.add_argument("-m", "--model", default=DEFAULT_MODEL)
        for o in opts:
            q.add_argument(*o[0], **o[1])
        q.set_defaults(func=cmd_actions)
        return q
    _act("import", "carga personas y política desde un archivo atalaya.actions/1", A("config"))
    _act("propose", "propone una acción y mide su costo antes", A("--by", required=True), A("--type", required=True, choices=["isolate", "block_flow", "revoke_access"]),
         A("--zone", action="append"), A("--asset", action="append"), A("--outside", action="store_true"),
         A("--flow", help="origen>destino:puerto"), A("--request", help="id de la solicitud de acceso (AR-0001)"), A("--reason", required=True))
    _act("approve", "aprueba una acción", A("id"), A("--by", required=True))
    _act("reject", "rechaza una acción", A("id"), A("--by", required=True), A("--reason", default=""))
    _act("execute", "ejecuta una acción aprobada (modo laboratorio: registra el cambio, no toca equipos)", A("id"), A("--by", required=True))
    _act("rollback", "revierte una acción ejecutada", A("id"), A("--by", required=True), A("--reason", required=True))
    _act("done", "registra que una persona hizo a mano una acción recomendada", A("id"), A("--by", required=True), A("--note", default=""))
    _act("freeze", "interruptor general: no se ejecuta nada hasta levantarlo", A("--by", required=True), A("--reason", default=""))
    _act("thaw", "levanta el interruptor general", A("--by", required=True), A("--reason", default=""))
    _act("sweep", "vence lo que pasó de su ventana")
    _act("verify", "comprueba que el registro de auditoría no fue alterado")
    _act("list", "lista las acciones y los problemas", A("--top", type=int, default=0))
    _act("suggest", "sugiere qué flujos bloquear para cerrar hallazgos, con su costo")

    ic = sub.add_parser("incidents", help="incidentes: correlaciona alertas, gestiona casos y genera la ficha")
    ics = ic.add_subparsers(dest="action", required=True)

    def _inc(name, help_, *opts):
        q = ics.add_parser(name, help=help_)
        q.add_argument("-m", "--model", default=DEFAULT_MODEL)
        for o in opts:
            q.add_argument(*o[0], **o[1])
        q.set_defaults(func=cmd_incidents)
        return q
    _inc("import", "carga personas y política desde un archivo atalaya.incidents/1", A("config"))
    _inc("list", "lista los incidentes", A("--top", type=int, default=0))
    _inc("show", "muestra la ficha de un incidente", A("id"))
    _inc("report", "escribe la ficha de un incidente en Markdown", A("id"), A("-o", "--out", default="incidente.md"))
    _inc("take", "toma un incidente", A("id"), A("--by", required=True), A("--assign", help="asignarlo a otra persona"))
    _inc("note", "agrega una nota", A("id"), A("--by", required=True), A("--text", required=True))
    _inc("status", "cambia el estado (investigating o contained)", A("id"), A("--by", required=True), A("--state", required=True, choices=["investigating", "contained"]))
    _inc("close", "cierra un incidente", A("id"), A("--by", required=True), A("--resolution", required=True, choices=["true_positive", "false_positive", "accepted_risk"]), A("--text", required=True))
    _inc("reopen", "reabre un incidente cerrado", A("id"), A("--by", required=True), A("--reason", required=True))
    _inc("verify", "comprueba que el registro de auditoría no fue alterado")

    rk = sub.add_parser("risk", help="índice de riesgo OT: calcula, explica, guarda fotos para la tendencia e informa")
    rks = rk.add_subparsers(dest="action", required=True)

    def _rk(name, help_, *opts):
        q = rks.add_parser(name, help=help_)
        q.add_argument("-m", "--model", default=DEFAULT_MODEL)
        for o in opts:
            q.add_argument(*o[0], **o[1])
        q.set_defaults(func=cmd_risk)
        return q
    _rk("import", "carga la política (pesos, costo por MWh) desde un archivo atalaya.risk/1", A("config"))
    _rk("show", "muestra el índice, sus componentes y el plan de reducción")
    _rk("snapshot", "guarda una foto del índice para ver la tendencia", A("--by", default=""), A("--label", default=""))
    _rk("history", "muestra las fotos guardadas")
    _rk("report", "escribe el informe en Markdown", A("--audience", choices=["exec", "tech"], default="exec"), A("-o", "--out", default="riesgo.md"))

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
    except (ModelError, PcapError, OSError, KeyError, ValueError, RecursionError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
