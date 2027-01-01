"""Invariantes físicas como código: reglas de solo datos sobre señales de proceso.

Una invariante dice algo que la física del proceso garantiza (una potencia coherente con la
corriente, una temperatura que no salta 30 grados en un segundo, un interruptor abierto sin
corriente). Un archivo `*.inv.json` trae una lista de invariantes. Son datos: no hay expresiones,
`eval` ni código, y cada campo se valida con rango y tope.

Tipos:
  range     {signal, min?, max?}
  rate      {signal, max_per_s}
  flatline  {signal, window_s, eps?}              sensor congelado o repetición (replay)
  relation  {y, x, slope, intercept?, tol}        |y - (slope*x + intercept)| <= tol
  implies   {if:{signal,op,value}, then:{...}}    si pasa lo primero, tiene que pasar lo segundo
  balance   {inputs:[...], outputs:[...], tol}    |suma(entradas) - suma(salidas)| <= tol
"""
import difflib
import math
import os
import re

from ..model import ModelError, read_json

SCHEMA = "atalaya.invariants/1"
SEVERITIES = ("high", "medium", "low", "info")
TYPES = ("range", "rate", "flatline", "relation", "implies", "balance")
OPS = {"gt": lambda a, b: a > b, "ge": lambda a, b: a >= b, "lt": lambda a, b: a < b,
       "le": lambda a, b: a <= b, "eq": lambda a, b: abs(a - b) < 1e-9}
MAX_INVARIANTS = 1000
MAX_TEXT = 300
MAX_LIST = 50
MAX_FILE_BYTES = 512 * 1024
MAX_ABS = 1e12
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
COMMON = {"id", "title", "severity", "asset", "description", "refs", "type", "min_samples", "merge_s"}
PER_TYPE = {
    "range": {"signal", "min", "max"},
    "rate": {"signal", "max_per_s"},
    "flatline": {"signal", "window_s", "eps"},
    "relation": {"y", "x", "slope", "intercept", "tol"},
    "implies": {"if", "then"},
    "balance": {"inputs", "outputs", "tol"},
}


class InvariantError(ModelError):
    pass


def _fail(where, msg):
    raise InvariantError(f"{where}: {msg}")


def _keys(d, allowed, where):
    if not isinstance(d, dict):
        _fail(where, "tiene que ser un objeto")
    for k in d:
        if k not in allowed:
            near = difflib.get_close_matches(str(k), sorted(allowed), n=1)
            _fail(where, f"clave desconocida '{str(k)[:40]}'" + (f" (¿quisiste decir '{near[0]}'?)" if near else ""))


def _text(v, where, maxlen=MAX_TEXT, allow_empty=False):
    if not isinstance(v, str) or (not v and not allow_empty):
        _fail(where, "tiene que ser un texto")
    if len(v) > maxlen or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", v):
        _fail(where, f"texto demasiado largo o con caracteres de control (máximo {maxlen})")
    return v


def _num(v, where, lo=-MAX_ABS, hi=MAX_ABS):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        _fail(where, f"tiene que ser un número finito entre {lo:g} y {hi:g}")
    return float(v)


def _signal(v, where):
    s = _text(v, where, 64)
    if s != s.strip():
        _fail(where, "el nombre de la señal no puede empezar ni terminar con espacios")
    return s


def _cond(d, where):
    _keys(d, {"signal", "op", "value"}, where)
    if "signal" not in d or "op" not in d or "value" not in d:
        _fail(where, "necesita signal, op y value")
    op = d["op"]
    if not isinstance(op, str) or op not in OPS:
        _fail(where, f"op tiene que ser una de {', '.join(OPS)}")
    return {"signal": _signal(d["signal"], where + ".signal"), "op": op, "value": _num(d["value"], where + ".value")}


class Invariant:
    def __init__(self, d, where="invariante"):
        if not isinstance(d, dict):
            _fail(where, "tiene que ser un objeto")
        t = d.get("type")
        if t not in TYPES:
            _fail(where, f"type tiene que ser una de {', '.join(TYPES)}")
        _keys(d, COMMON | PER_TYPE[t], where)
        iid = d.get("id")
        if not isinstance(iid, str) or not _ID.match(iid):
            _fail(where, "id inválido (minúsculas, dígitos, . _ -, hasta 64)")
        where = f"invariante '{iid}'"
        self.id, self.type = iid, t
        self.title = _text(d.get("title", iid), where + ".title")
        self.severity = d.get("severity", "medium")
        if self.severity not in SEVERITIES:
            _fail(where, f"severity tiene que ser una de {', '.join(SEVERITIES)}")
        self.asset = _text(d["asset"], where + ".asset", 64) if "asset" in d else ""
        self.description = _text(d.get("description", ""), where + ".description", allow_empty=True)
        refs = d.get("refs", [])
        if not isinstance(refs, list) or len(refs) > MAX_LIST:
            _fail(where, "refs tiene que ser una lista corta")
        self.refs = [_text(r, where + ".refs") for r in refs]
        self.min_samples = int(_num(d.get("min_samples", 2), where + ".min_samples", 1, 100000))
        self.merge_s = _num(d.get("merge_s", 5), where + ".merge_s", 0, 86400)
        self.p = {}
        if t == "range":
            self.p["signal"] = _signal(d.get("signal"), where + ".signal")
            if "min" not in d and "max" not in d:
                _fail(where, "range necesita min, max o ambos")
            self.p["min"] = _num(d["min"], where + ".min") if "min" in d else None
            self.p["max"] = _num(d["max"], where + ".max") if "max" in d else None
            if None not in (self.p["min"], self.p["max"]) and self.p["min"] > self.p["max"]:
                _fail(where, "min no puede ser mayor que max")
            self.signals = [self.p["signal"]]
        elif t == "rate":
            self.p["signal"] = _signal(d.get("signal"), where + ".signal")
            self.p["max_per_s"] = _num(d.get("max_per_s"), where + ".max_per_s", 0, MAX_ABS)
            self.signals = [self.p["signal"]]
        elif t == "flatline":
            self.p["signal"] = _signal(d.get("signal"), where + ".signal")
            self.p["window_s"] = _num(d.get("window_s"), where + ".window_s", 0, 10 * 86400)
            self.p["eps"] = _num(d.get("eps", 0), where + ".eps", 0, MAX_ABS)
            self.signals = [self.p["signal"]]
        elif t == "relation":
            self.p["y"] = _signal(d.get("y"), where + ".y")
            self.p["x"] = _signal(d.get("x"), where + ".x")
            if self.p["x"] == self.p["y"]:
                _fail(where, "x e y tienen que ser señales distintas")
            self.p["slope"] = _num(d.get("slope"), where + ".slope")
            self.p["intercept"] = _num(d.get("intercept", 0), where + ".intercept")
            self.p["tol"] = _num(d.get("tol"), where + ".tol", 0, MAX_ABS)
            self.signals = [self.p["y"], self.p["x"]]
        elif t == "implies":
            if "if" not in d or "then" not in d:
                _fail(where, "implies necesita 'if' y 'then'")
            self.p["if"] = _cond(d["if"], where + ".if")
            self.p["then"] = _cond(d["then"], where + ".then")
            self.signals = [self.p["if"]["signal"], self.p["then"]["signal"]]
        else:
            for k in ("inputs", "outputs"):
                v = d.get(k)
                if not isinstance(v, list) or not v or len(v) > MAX_LIST:
                    _fail(where, f"{k} tiene que ser una lista de 1 a {MAX_LIST} señales")
                self.p[k] = [_signal(x, f"{where}.{k}") for x in v]
            self.p["tol"] = _num(d.get("tol"), where + ".tol", 0, MAX_ABS)
            self.signals = list(dict.fromkeys(self.p["inputs"] + self.p["outputs"]))

    def meta(self):
        return {"id": self.id, "title": self.title, "severity": self.severity, "asset": self.asset,
                "description": self.description, "type": self.type, "signals": list(self.signals),
                "refs": list(self.refs)}

    def checker(self, data, times):
        """Devuelve f(i) -> desvío (>0 si se viola) o None si falta algún dato."""
        p = self.p
        t = self.type
        if t == "range":
            col, lo, hi = data[p["signal"]], p["min"], p["max"]

            def f(i):
                v = col[i]
                if v != v:
                    return None
                if lo is not None and v < lo:
                    return lo - v
                if hi is not None and v > hi:
                    return v - hi
                return 0.0
        elif t == "rate":
            col, lim = data[p["signal"]], p["max_per_s"]

            def f(i):
                if i == 0:
                    return None
                a, b = col[i - 1], col[i]
                dt = times[i] - times[i - 1]
                if a != a or b != b or dt <= 0:
                    return None
                return max(0.0, abs(b - a) / dt - lim)
        elif t == "flatline":
            col, win, eps = data[p["signal"]], p["window_s"], p["eps"]
            st = {"anchor": None, "t0": 0.0}

            def f(i):
                v = col[i]
                if v != v:
                    st["anchor"] = None
                    return None
                a = st["anchor"]
                if a is None or abs(v - a) > eps:
                    st["anchor"], st["t0"] = v, times[i]
                    return 0.0
                held = times[i] - st["t0"]
                return held - win if held >= win else 0.0
        elif t == "relation":
            y, x = data[p["y"]], data[p["x"]]
            k, c, tol = p["slope"], p["intercept"], p["tol"]

            def f(i):
                a, b = y[i], x[i]
                if a != a or b != b:
                    return None
                return max(0.0, abs(a - (k * b + c)) - tol)
        elif t == "implies":
            ca, cb = p["if"], p["then"]
            a_col, b_col = data[ca["signal"]], data[cb["signal"]]
            oa, ob, va, vb = OPS[ca["op"]], OPS[cb["op"]], ca["value"], cb["value"]

            def f(i):
                a, b = a_col[i], b_col[i]
                if a != a or b != b:
                    return None
                if oa(a, va) and not ob(b, vb):
                    return abs(b - vb) or 1.0
                return 0.0
        else:
            ins = [data[s] for s in p["inputs"]]
            outs = [data[s] for s in p["outputs"]]
            tol = p["tol"]

            def f(i):
                a = b = 0.0
                for c in ins:
                    v = c[i]
                    if v != v:
                        return None
                    a += v
                for c in outs:
                    v = c[i]
                    if v != v:
                        return None
                    b += v
                return max(0.0, abs(a - b) - tol)
        return f


def parse_invariants(data, where="invariantes"):
    if not isinstance(data, dict):
        _fail(where, "tiene que ser un objeto")
    _keys(data, {"schema", "invariants", "meta"}, where)
    if data.get("schema") != SCHEMA:
        _fail(where, f"schema tiene que ser '{SCHEMA}'")
    items = data.get("invariants")
    if not isinstance(items, list) or not items or len(items) > MAX_INVARIANTS:
        _fail(where, f"'invariants' tiene que ser una lista de 1 a {MAX_INVARIANTS}")
    out, seen = [], set()
    for n, d in enumerate(items):
        inv = Invariant(d, f"{where}[{n}]")
        if inv.id in seen:
            _fail(where, f"id repetido: {inv.id}")
        seen.add(inv.id)
        out.append(inv)
    return out


def load_invariants(path):
    base = os.path.basename(str(path))
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise InvariantError(f"{base} es demasiado grande (máximo {MAX_FILE_BYTES // 1024} KB)")
    except OSError as exc:
        raise InvariantError(f"no se pudo abrir {base}: {exc.strerror or exc}") from exc
    return parse_invariants(read_json(path), base)
