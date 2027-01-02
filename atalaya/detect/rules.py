"""Reglas de detección como código.

Una regla es un archivo JSON (`*.rule.json`) que describe un comportamiento de red OT que merece
una alerta, con sus propias pruebas contra capturas. El formato es de solo datos:

  * No hay expresiones, expresiones regulares ni código: solo comparaciones exactas, listas y
    subredes. Una regla escrita por un tercero no puede ejecutar nada ni colgar el motor.
  * Se valida de forma estricta: una clave desconocida, un tipo equivocado o un nombre de función
    que no existe es un error (una regla con un typo no debe quedar silenciosamente inútil).
  * Los límites (cantidad de reglas, largo de textos, tamaño de listas) acotan lo que una regla
    puede pedir.

Formato (`atalaya.rule/1`):

    {"schema": "atalaya.rule/1", "id": "s7-plc-stop", "title": "...", "severity": "high",
     "description": "...", "refs": ["MITRE ATT&CK for ICS T0816"], "tags": ["s7"],
     "match": {"protocol": "s7comm", "function": "PLC Stop", "src": {"not_asset": ["eng-ws"]}},
     "threshold": {"count": 5, "window_s": 10, "group_by": ["src", "dst"]},
     "suppress_s": 60,
     "tests": [{"name": "...", "capture": "captures/x.pcap", "model": "captures/planta.json",
                "expect": {"alerts": 1, "src": ["10.10.1.99"]}}]}
"""
import difflib
import ipaddress
import json
import os
import re

from ..capture import protocols as P
from ..model import ModelError, is_public, read_json

SCHEMA = "atalaya.rule/1"
SEVERITIES = ("high", "medium", "low", "info")

MAX_RULES = 500
MAX_TEXT = 300
MAX_LIST = 100
MAX_TESTS = 20
MAX_FILE_BYTES = 256 * 1024

_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_GENERIC_FN = re.compile(r"^(Function|Type) (0x)?[0-9a-fA-F]{1,4}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

_TOP = {"schema", "id", "title", "description", "severity", "refs", "tags", "match", "threshold",
        "suppress_s", "tests"}
_COND = {"event", "protocol", "function", "state_changing", "critical", "port", "transport", "src", "dst"}
_SEL = {"asset", "not_asset", "zone", "not_zone", "unknown", "public", "cidr", "not_cidr"}
_MODEL_SEL = {"asset", "not_asset", "zone", "not_zone", "unknown"}
_THRESHOLD = {"count", "window_s", "group_by"}
_GROUPS = ("src", "dst", "function", "port")
_TEST = {"name", "capture", "model", "expect"}
_EXPECT = {"alerts", "src"}

FUNCTIONS = {}
for _table in (P.MODBUS_FUNCS, P.S7_FUNCS, P.DNP3_FUNCS, P.IEC104_TYPES, P.ENIP_COMMANDS):
    for _name in _table.values():
        FUNCTIONS[_name.lower()] = _name
for _name in P.OPCUA_MESSAGES.values():
    FUNCTIONS[_name.lower()] = _name


class RuleError(ModelError):
    """Una regla (o su archivo) no es válida."""


def _fail(where, msg):
    raise RuleError(f"{where}: {msg}")


def _text(v, where, maxlen=MAX_TEXT, allow_empty=False):
    if not isinstance(v, str) or (not v and not allow_empty):
        _fail(where, "debe ser un texto" + ("" if allow_empty else " no vacío"))
    if len(v) > maxlen:
        _fail(where, f"es demasiado largo (máximo {maxlen} caracteres)")
    if _CTRL.search(v):
        _fail(where, "no puede tener caracteres de control")
    return v


def _list(v, where, item, maxlen=MAX_LIST):
    if not isinstance(v, list) or not v:
        _fail(where, "debe ser una lista no vacía")
    if len(v) > maxlen:
        _fail(where, f"tiene demasiados elementos (máximo {maxlen})")
    return [item(x, f"{where}[{i}]") for i, x in enumerate(v)]


def _one_or_list(v, where, item):
    return _list(v if isinstance(v, list) else [v], where, item)


def _keys(d, allowed, where):
    if not isinstance(d, dict):
        _fail(where, "debe ser un objeto")
    extra = sorted(str(k) for k in d if k not in allowed)
    if extra:
        close = difflib.get_close_matches(extra[0], sorted(allowed), n=1)
        hint = f" (¿{close[0]}?)" if close else ""
        _fail(where, f"clave desconocida: {extra[0][:40]!r}{hint}")


def _int(v, where, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        _fail(where, f"debe ser un entero entre {lo} y {hi}")
    return v


def _num(v, where, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or not lo < v <= hi:
        _fail(where, f"debe ser un número mayor que {lo} y hasta {hi}")
    return float(v)


def _bool(v, where):
    if not isinstance(v, bool):
        _fail(where, "debe ser verdadero o falso")
    return v


def _id(v, where):
    if not isinstance(v, str) or not _ID.match(v):
        _fail(where, "id inválido: usá minúsculas, números, '.', '_' o '-' (hasta 64 caracteres)")
    return v


def _function(v, where):
    name = _text(v, where, 60)
    if name.lower() in FUNCTIONS:
        return FUNCTIONS[name.lower()]
    if _GENERIC_FN.match(name):
        return name
    close = difflib.get_close_matches(name.lower(), list(FUNCTIONS), n=1)
    hint = f" (¿{FUNCTIONS[close[0]]}?)" if close else ""
    _fail(where, f"función desconocida: {name[:40]!r}{hint}")


def _cidr(v, where):
    try:
        return ipaddress.ip_network(_text(v, where, 50), strict=False)
    except ValueError:
        _fail(where, f"subred inválida: {str(v)[:50]!r}")


class Selector:
    """Condiciones sobre un extremo de la comunicación (origen o destino)."""

    def __init__(self, d, where):
        _keys(d, _SEL, where)
        if not d:
            _fail(where, "no puede estar vacío")
        self.assets = frozenset(_list(d["asset"], f"{where}.asset", lambda x, w: _text(x, w, 80))) if "asset" in d else None
        self.not_assets = frozenset(_list(d["not_asset"], f"{where}.not_asset", lambda x, w: _text(x, w, 80))) if "not_asset" in d else None
        self.zones = frozenset(_list(d["zone"], f"{where}.zone", lambda x, w: _text(x, w, 80))) if "zone" in d else None
        self.not_zones = frozenset(_list(d["not_zone"], f"{where}.not_zone", lambda x, w: _text(x, w, 80))) if "not_zone" in d else None
        self.unknown = _bool(d["unknown"], f"{where}.unknown") if "unknown" in d else None
        self.public = _bool(d["public"], f"{where}.public") if "public" in d else None
        self.cidrs = _list(d["cidr"], f"{where}.cidr", _cidr) if "cidr" in d else None
        self.not_cidrs = _list(d["not_cidr"], f"{where}.not_cidr", _cidr) if "not_cidr" in d else None
        self.needs_model = bool(_MODEL_SEL & set(d))

    def matches(self, ip, ctx):
        info = ctx.info(ip)
        if self.assets is not None and info.asset not in self.assets:
            return False
        if self.not_assets is not None and info.asset in self.not_assets:
            return False
        if self.zones is not None and info.zone not in self.zones:
            return False
        if self.not_zones is not None and info.zone in self.not_zones:
            return False
        if self.unknown is not None and (not info.declared) != self.unknown:
            return False
        if self.public is not None and info.public != self.public:
            return False
        if self.cidrs is not None or self.not_cidrs is not None:
            addr = info.addr
            if addr is None:
                return False
            if self.cidrs is not None and not any(addr.version == n.version and addr in n for n in self.cidrs):
                return False
            if self.not_cidrs is not None and any(addr.version == n.version and addr in n for n in self.not_cidrs):
                return False
        return True


class Condition:
    """Un conjunto de condiciones que se cumplen todas a la vez."""

    def __init__(self, d, where):
        _keys(d, _COND, where)
        event = d.get("event", "request")
        if event not in ("request", "connect"):
            _fail(f"{where}.event", "debe ser 'request' o 'connect'")
        self.event = event
        self.protocols = frozenset(_one_or_list(d["protocol"], f"{where}.protocol", self._protocol)) if "protocol" in d else None
        self.functions = frozenset(f.lower() for f in _one_or_list(d["function"], f"{where}.function", _function)) if "function" in d else None
        self.state_changing = _bool(d["state_changing"], f"{where}.state_changing") if "state_changing" in d else None
        self.critical = _bool(d["critical"], f"{where}.critical") if "critical" in d else None
        self.ports = frozenset(_one_or_list(d["port"], f"{where}.port", lambda x, w: _int(x, w, 1, 65535))) if "port" in d else None
        if "transport" in d and d["transport"] not in ("tcp", "udp"):
            _fail(f"{where}.transport", "debe ser 'tcp' o 'udp'")
        self.transport = d.get("transport")
        self.src = Selector(d["src"], f"{where}.src") if "src" in d else None
        self.dst = Selector(d["dst"], f"{where}.dst") if "dst" in d else None
        if event == "connect" and (self.functions or self.state_changing is not None or self.critical is not None):
            _fail(where, "un evento 'connect' no tiene función: quitá function, state_changing y critical")
        self.needs_model = any(s is not None and s.needs_model for s in (self.src, self.dst))

    @staticmethod
    def _protocol(v, where):
        if not isinstance(v, str) or v not in P.PROTOCOL_LABELS:
            _fail(where, f"protocolo desconocido: {str(v)[:40]!r} (válidos: {', '.join(sorted(P.PROTOCOL_LABELS))})")
        return v

    def matches(self, ev, ctx):
        if ev.kind != self.event:
            return False
        if self.protocols is not None and ev.protocol not in self.protocols:
            return False
        if self.functions is not None and ev.function.lower() not in self.functions:
            return False
        if self.state_changing is not None and ev.state_changing != self.state_changing:
            return False
        if self.critical is not None and ev.critical != self.critical:
            return False
        if self.ports is not None and ev.port not in self.ports:
            return False
        if self.transport is not None and ev.transport != self.transport:
            return False
        if self.src is not None and not self.src.matches(ev.src_ip, ctx):
            return False
        if self.dst is not None and not self.dst.matches(ev.dst_ip, ctx):
            return False
        return True


class Rule:
    def __init__(self, d, where="regla"):
        _keys(d, _TOP, where)
        for k in ("schema", "id", "title", "severity", "match"):
            if k not in d:
                _fail(where, f"falta '{k}'")
        if d["schema"] != SCHEMA:
            _fail(f"{where}.schema", f"esquema no soportado: {str(d['schema'])[:40]!r} (se esperaba {SCHEMA})")
        self.id = _id(d["id"], f"{where}.id")
        where = f"regla {self.id}"
        self.title = _text(d["title"], f"{where}.title", 160)
        self.description = _text(d.get("description", ""), f"{where}.description", 600, allow_empty=True)
        if d["severity"] not in SEVERITIES:
            _fail(f"{where}.severity", f"debe ser una de {', '.join(SEVERITIES)}")
        self.severity = d["severity"]
        self.refs = _list(d["refs"], f"{where}.refs", lambda x, w: _text(x, w, 160)) if "refs" in d else []
        self.tags = _list(d["tags"], f"{where}.tags", lambda x, w: _text(x, w, 40)) if "tags" in d else []

        m = d["match"]
        if isinstance(m, dict) and "any_of" in m:
            if set(m) - {"any_of", "event"}:
                _fail(f"{where}.match", "con 'any_of' solo puede ir 'event' además")
            base = {"event": m["event"]} if "event" in m else {}
            alts = _list(m["any_of"], f"{where}.match.any_of", lambda x, w: x)
            self.conds = []
            for i, a in enumerate(alts):
                if not isinstance(a, dict):
                    _fail(f"{where}.match.any_of[{i}]", "debe ser un objeto")
                self.conds.append(Condition({**base, **a}, f"{where}.match.any_of[{i}]"))
        else:
            self.conds = [Condition(m, f"{where}.match")]
        if not any(set(c) - {"event"} for c in ([m] if "any_of" not in m else m["any_of"]) if isinstance(c, dict)):
            _fail(f"{where}.match", "una regla sin condiciones alertaría con todo el tráfico")
        self.needs_model = any(c.needs_model for c in self.conds)

        self.threshold = None
        if "threshold" in d:
            t = d["threshold"]
            _keys(t, _THRESHOLD, f"{where}.threshold")
            for k in ("count", "window_s"):
                if k not in t:
                    _fail(f"{where}.threshold", f"falta '{k}'")
            groups = _list(t["group_by"], f"{where}.threshold.group_by", lambda x, w: x if x in _GROUPS else _fail(w, f"debe ser una de {', '.join(_GROUPS)}")) if "group_by" in t else ["src"]
            self.threshold = {"count": _int(t["count"], f"{where}.threshold.count", 2, 100000),
                              "window_s": _num(t["window_s"], f"{where}.threshold.window_s", 0, 86400),
                              "group_by": sorted(set(groups))}
        self.suppress_s = _num(d["suppress_s"], f"{where}.suppress_s", 0, 86400) if "suppress_s" in d else 60.0

        tests = d.get("tests", [])
        if not isinstance(tests, list) or len(tests) > MAX_TESTS:
            _fail(f"{where}.tests", f"debe ser una lista de hasta {MAX_TESTS} pruebas")
        self.tests = [self._test(t, f"{where}.tests[{i}]") for i, t in enumerate(tests)]

    @staticmethod
    def _test(t, where):
        _keys(t, _TEST, where)
        for k in ("name", "capture", "expect"):
            if k not in t:
                _fail(where, f"falta '{k}'")
        e = t["expect"]
        _keys(e, _EXPECT, f"{where}.expect")
        if "alerts" not in e:
            _fail(f"{where}.expect", "falta 'alerts'")
        out = {"name": _text(t["name"], f"{where}.name", 160),
               "capture": _text(t["capture"], f"{where}.capture", 200),
               "model": _text(t["model"], f"{where}.model", 200) if "model" in t else None,
               "alerts": _int(e["alerts"], f"{where}.expect.alerts", 0, 100000)}
        if "src" in e:
            out["src"] = sorted(set(_list(e["src"], f"{where}.expect.src", lambda x, w: _text(x, w, 50))))
        return out

    def matches(self, ev, ctx):
        return any(c.matches(ev, ctx) for c in self.conds)

    def scope(self):
        """Dónde podría disparar la regla (evento, protocolos y destino). Lo usa el análisis de cobertura."""
        out = []
        for c in self.conds:
            d = {"event": c.event, "protocols": sorted(c.protocols) if c.protocols else []}
            s = c.dst
            if s is not None:
                sel = {"assets": s.assets, "not_assets": s.not_assets, "zones": s.zones, "not_zones": s.not_zones}
                dst = {k: sorted(v) for k, v in sel.items() if v is not None}
                if s.public is not None:
                    dst["public"] = s.public
                if s.unknown is not None:
                    dst["unknown"] = s.unknown
                d["dst"] = dst
            out.append(d)
        return out

    def meta(self):
        return {"id": self.id, "title": self.title, "severity": self.severity,
                "description": self.description[:MAX_TEXT], "refs": list(self.refs), "tags": list(self.tags),
                "scope": self.scope()}


def parse_rule(data, where="regla"):
    return Rule(data, where)


def load_rule_file(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise RuleError(f"{os.path.basename(path)}: archivo demasiado grande (máximo {MAX_FILE_BYTES // 1024} KB)")
        data = read_json(path)
    except ModelError as exc:
        raise RuleError(f"{os.path.basename(path)}: {exc}") from exc
    try:
        return Rule(data, os.path.basename(path))
    except RuleError as exc:
        raise RuleError(f"{os.path.basename(path)}: {exc}") from exc


def load_rules(directory):
    """Carga todas las reglas `*.rule.json` de una carpeta (sin recorrer subcarpetas)."""
    if not os.path.isdir(directory):
        raise RuleError(f"no existe la carpeta de reglas: {directory}")
    names = sorted(n for n in os.listdir(directory) if n.endswith(".rule.json") and not n.startswith("."))
    if len(names) > MAX_RULES:
        raise RuleError(f"demasiadas reglas (máximo {MAX_RULES})")
    rules, seen = [], {}
    for n in names:
        path = os.path.join(directory, n)
        if not os.path.isfile(path):
            continue
        r = load_rule_file(path)
        if r.id in seen:
            raise RuleError(f"{n}: el id {r.id!r} ya lo usa {seen[r.id]}")
        seen[r.id] = n
        rules.append(r)
    if not rules:
        raise RuleError(f"no hay archivos *.rule.json en {directory}")
    return rules


class Info:
    __slots__ = ("asset", "zone", "declared", "public", "addr")

    def __init__(self, asset, zone, declared, public, addr):
        self.asset, self.zone, self.declared, self.public, self.addr = asset, zone, declared, public, addr


_OBSERVED = ("captura:", "otscope:")


class Context:
    """Lo que las reglas saben de cada IP: activo, zona, si está declarado y si es pública."""

    MAX_CACHE = 200_000

    def __init__(self, model=None):
        self.model = model
        self._cache = {}
        self._nets = []
        if model is not None:
            for zid, z in model.zones.items():
                for c in z.get("cidrs", []):
                    try:
                        self._nets.append((ipaddress.ip_network(c, strict=False), zid))
                    except ValueError:
                        continue

    def info(self, ip):
        hit = self._cache.get(ip)
        if hit is not None:
            return hit
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        asset = zone = None
        declared = False
        if self.model is not None:
            asset = self.model.asset_at(ip)
            if asset:
                a = self.model.assets[asset]
                zone = a.get("zone") or None
                declared = any(not str(s).startswith(_OBSERVED) for s in a.get("sources", []))
            if zone is None and addr is not None:
                best = None
                for net, zid in self._nets:
                    if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                        best = (net, zid)
                zone = best[1] if best else None
        info = Info(asset, zone, declared, is_public(ip), addr)
        if len(self._cache) < self.MAX_CACHE:
            self._cache[ip] = info
        return info


def to_json(rule_data):
    """Serialización estable para guardar una regla."""
    return json.dumps(rule_data, indent=2, ensure_ascii=False) + "\n"
