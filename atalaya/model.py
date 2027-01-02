"""Modelo de planta de Atalaya (esquema `atalaya.plant/1`).

Es la única fuente de verdad: los importadores lo llenan y los motores lo leen.
Se guarda como JSON legible, pensado para versionarse con git.
"""
import ipaddress
import json
import re
import unicodedata
from collections import Counter

from . import purdue

SCHEMA = "atalaya.plant/1"
_UNION_FIELDS = {"protocols", "sources", "cidrs"}


class ModelError(ValueError):
    """El archivo no es un modelo válido."""


def read_json(path):
    """Lee un JSON UTF-8. Todo problema del archivo sale como ModelError (nunca un traceback)."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as exc:
        raise ModelError(f"JSON inválido en {path}: {exc}") from exc
    except RecursionError:
        raise ModelError(f"JSON demasiado anidado en {path}") from None
    except UnicodeDecodeError:
        raise ModelError(f"{path} no es un texto UTF-8 válido") from None


def _port(v):
    """Puerto como entero entre 0 y 65535; lo demás es un ModelError."""
    if v is None or v == "":
        return 0
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError):
        raise ModelError(f"puerto inválido: {str(v)[:20]!r}") from None
    if isinstance(v, bool) or not 0 <= n <= 65535:
        raise ModelError(f"puerto fuera de rango: {str(v)[:20]!r}")
    return n


def slug(text):
    t = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-") or "x"


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _empty(v):
    return v is None or v == "" or v == [] or v == {}


def _fill(rec, fields):
    """Completa solo lo vacío: el primer dato cargado (el declarado) gana."""
    for k, v in fields.items():
        if _empty(v):
            continue
        if k in _UNION_FIELDS:
            cur = rec.setdefault(k, [])
            for item in v:
                if item not in cur:
                    cur.append(item)
        elif _empty(rec.get(k)):
            rec[k] = v


_STR, _INT, _NUM, _BOOL, _STRS, _DICT, _LIST = "str", "int", "num", "bool", "strs", "dict", "list"
_SHAPES = {
    "zones": {"id": _STR, "name": _STR, "short": _STR, "description": _STR, "purdue": _STR,
              "purdue_inferred": _BOOL, "cidrs": _STRS},
    "assets": {"id": _STR, "ip": _STR, "mac": _STR, "vendor": _STR, "name": _STR, "type": _STR,
               "notes": _STR, "zone": _STR, "role_guess": _STR, "criticality": _STR, "level": _NUM,
               "protocols": _STRS, "sources": _STRS},
    "flows": {"id": _STR, "src": _STR, "dst": _STR, "protocol": _STR, "transport": _STR,
              "port": _INT, "state_changing": _INT, "declared": _BOOL, "observed": _BOOL,
              "answered": _BOOL, "functions": _DICT, "sources": _STRS, "external_findings": _LIST},
    "conduits": {"id": _STR, "from": _STR, "to": _STR, "protocol": _STR, "purpose": _STR, "port": _INT},
}
_REQUIRED = {"zones": ("id",), "assets": ("id",), "flows": ("id", "src", "dst"),
             "conduits": ("id", "from", "to")}
_CHECKS = {
    _STR: lambda v: isinstance(v, str),
    _INT: lambda v: isinstance(v, int) and not isinstance(v, bool),
    _NUM: lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v == v,
    _BOOL: lambda v: isinstance(v, bool),
    _STRS: lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
    _DICT: lambda v: isinstance(v, dict) and all(isinstance(k, str) for k in v),
    _LIST: lambda v: isinstance(v, list),
}


def _check_shapes(d):
    """Comprueba la forma del archivo para que los motores puedan confiar en los tipos.

    Un modelo viene de un archivo, y un archivo puede traer cualquier cosa. Lo que no pasa acá
    sale como `ModelError`, no como un `TypeError` en el medio de un motor.
    """
    if not isinstance(d.get("meta", {}), dict):
        raise ModelError("modelo mal formado: 'meta' debe ser un objeto")
    for section, spec in _SHAPES.items():
        items = d.get(section, [])
        if not isinstance(items, list):
            raise ModelError(f"modelo mal formado: '{section}' debe ser una lista")
        for rec in items:
            if not isinstance(rec, dict):
                raise ModelError(f"modelo mal formado: cada elemento de '{section}' debe ser un objeto")
            for key in _REQUIRED[section]:
                if not isinstance(rec.get(key), str) or not rec[key]:
                    raise ModelError(f"modelo mal formado: falta '{key}' (texto) en un elemento de '{section}'")
            for key, kind in spec.items():
                if rec.get(key) is not None and not _CHECKS[kind](rec[key]):
                    raise ModelError(f"modelo mal formado: '{key}' de {section}/{rec['id'][:40]} "
                                     f"tiene un tipo inválido")


def _access_empty(ra):
    from .access.store import is_empty
    return is_empty(ra)


def _incidents_empty(x):
    from .incidents.store import is_empty
    return is_empty(x)


def _risk_empty(x):
    from .risk.store import is_empty
    return is_empty(x)


def _actions_empty(ac):
    from .actions.store import is_empty
    return is_empty(ac)


class Model:
    def __init__(self, data=None):
        d = data or {}
        if d and not isinstance(d, dict):
            raise ModelError("el modelo debe ser un objeto JSON")
        if d and d.get("schema") != SCHEMA:
            raise ModelError(f"esquema no soportado: {str(d.get('schema'))[:40]!r} (se esperaba {SCHEMA})")
        _check_shapes(d)
        try:
            self.meta = dict(d.get("meta", {}))
            self.zones = {z["id"]: dict(z) for z in d.get("zones", [])}
            self.assets = {a["id"]: dict(a) for a in d.get("assets", [])}
            self.conduits = [dict(c) for c in d.get("conduits", [])]
            self.flows = {f["id"]: dict(f) for f in d.get("flows", [])}
            self.process = d.get("process")
            from .functions import load_records
            self.functions = {f["id"]: f for f in load_records(d.get("functions", []))}
            from .detect.store import DetectionError, normalize
            try:
                self.detections = normalize(d.get("detections"))
            except DetectionError as exc:
                raise ModelError(str(exc)) from exc
            from .process.store import PhysicsError, normalize as normalize_physical
            try:
                self.physical = normalize_physical(d.get("physical"))
            except PhysicsError as exc:
                raise ModelError(str(exc)) from exc
            from .access.store import AccessError, normalize as normalize_access
            try:
                self.remote_access = normalize_access(d.get("remote_access"))
            except AccessError as exc:
                raise ModelError(str(exc)) from exc
            from .actions.store import ActionError, normalize as normalize_actions
            try:
                self.actions = normalize_actions(d.get("actions"))
            except ActionError as exc:
                raise ModelError(str(exc)) from exc
            from .incidents.store import IncidentError, normalize as normalize_incidents
            try:
                self.incidents = normalize_incidents(d.get("incidents"))
            except IncidentError as exc:
                raise ModelError(str(exc)) from exc
            from .risk.store import RiskError, normalize as normalize_risk
            try:
                self.risk = normalize_risk(d.get("risk"))
            except RiskError as exc:
                raise ModelError(str(exc)) from exc
            self._ip, self._fkey = {}, {}
            self._reindex()
        except (KeyError, TypeError, AttributeError) as exc:
            raise ModelError(f"modelo mal formado: {exc!r}") from exc

    # -- índices ----------------------------------------------------------------
    @staticmethod
    def _key(f):
        return (f["src"], f["dst"], _port(f.get("port")), f.get("transport", "tcp"))

    def _reindex(self):
        self._ip = {a["ip"]: i for i, a in self.assets.items() if a.get("ip")}
        self._fkey = {self._key(f): i for i, f in self.flows.items()}

    # -- zonas ------------------------------------------------------------------
    def upsert_zone(self, zid, **fields):
        z = self.zones.setdefault(zid, {"id": zid})
        _fill(z, fields)
        return zid

    def zone_rank(self, zid):
        z = self.zones.get(zid)
        return purdue.rank(z.get("purdue", "")) if z else None

    # -- activos ----------------------------------------------------------------
    def find_asset(self, ref):
        """Busca por id, IP o nombre (sin distinguir mayúsculas)."""
        ref = str(ref or "").strip()
        if ref in self.assets:
            return ref
        if ref in self._ip:
            return self._ip[ref]
        target = slug(ref)
        for aid, a in self.assets.items():
            if aid == target or slug(a.get("name", "")) == target:
                return aid
        return None

    def upsert_asset(self, id=None, ip=None, source=None, **fields):
        aid = None
        if ip and ip in self._ip:
            aid = self._ip[ip]
        elif id and id in self.assets:
            aid = id
        if aid is None:
            if id:
                base = id
            elif fields.get("name"):
                base = slug(fields["name"])
            else:
                base = "h-" + (ip or "x").replace(".", "-")
            aid, n = base, 2
            while aid in self.assets:
                aid, n = f"{base}-{n}", n + 1
            self.assets[aid] = {"id": aid}
        rec = self.assets[aid]
        extra = dict(fields)
        if ip:
            extra["ip"] = ip
        if source:
            extra["sources"] = [source]
        _fill(rec, extra)
        if rec.get("ip"):
            self._ip[rec["ip"]] = aid
        return aid

    def asset_at(self, ip):
        """Id del activo con esa IP, o None."""
        return self._ip.get(ip)

    def zone_of(self, aid):
        return self.assets.get(aid, {}).get("zone") or None

    # -- conductos y flujos -----------------------------------------------------
    def add_conduit(self, from_zone, to_zone, port=0, protocol="", purpose="", id=None):
        sig = (from_zone, to_zone, _port(port), protocol.lower())
        for c in self.conduits:
            if (c["from"], c["to"], _port(c.get("port")), c.get("protocol", "").lower()) == sig:
                return c["id"]
        cid = id or f"C{len(self.conduits) + 1}"
        self.conduits.append({"id": cid, "from": from_zone, "to": to_zone,
                              "protocol": protocol, "port": _port(port), "purpose": purpose})
        return cid

    def find_conduit(self, zs, zd, port):
        """Conducto de zs a zd que cubre el puerto (puerto 0 = cualquiera)."""
        for c in self.conduits:
            if c["from"] != zs or c["to"] != zd:
                continue
            cp = _port(c.get("port"))
            if cp == 0 or _port(port) == 0 or cp == _port(port):
                return c
        return None

    def _next_flow_id(self):
        n = len(self.flows) + 1
        while f"F-{n:03d}" in self.flows:
            n += 1
        return f"F-{n:03d}"

    def upsert_flow(self, src, dst, port=0, transport="tcp", protocol="", declared=False,
                    observed=False, answered=None, state_changing=0, functions=None,
                    source=None, flow_id=None, external_findings=None):
        key = (src, dst, _port(port), transport)
        fid = self._fkey.get(key)
        if fid is None:
            fid = flow_id if flow_id and flow_id not in self.flows else self._next_flow_id()
            self.flows[fid] = {
                "id": fid, "src": src, "dst": dst, "protocol": "", "port": _port(port),
                "transport": transport, "declared": False, "observed": False,
                "answered": None, "state_changing": 0, "functions": {}, "sources": [],
                "external_findings": []}
            self._fkey[key] = fid
        f = self.flows[fid]
        if protocol and not f["protocol"]:
            f["protocol"] = protocol
        f["declared"] = f["declared"] or declared
        f["observed"] = f["observed"] or observed
        if answered is not None:
            f["answered"] = answered if f["answered"] is None else (f["answered"] or answered)
        f["state_changing"] += int(state_changing)
        if functions:
            merged = Counter(f["functions"])
            merged.update(functions)
            f["functions"] = dict(sorted(merged.items()))
        if source and source not in f["sources"]:
            f["sources"].append(source)
        for ef in external_findings or []:
            if ef not in f["external_findings"]:
                f["external_findings"].append(ef)
        return fid

    # -- enriquecimiento --------------------------------------------------------
    def assign_zones(self):
        """Asigna zona por subred (gana el prefijo más largo). Devuelve cuántos activos."""
        nets = []
        for zid, z in self.zones.items():
            for c in z.get("cidrs", []):
                try:
                    nets.append((ipaddress.ip_network(c, strict=False), zid))
                except ValueError:
                    continue
        n = 0
        for a in self.assets.values():
            if a.get("zone") or not a.get("ip"):
                continue
            try:
                addr = ipaddress.ip_address(a["ip"])
            except ValueError:
                continue
            best = None
            for net, zid in nets:
                if addr.version == net.version and addr in net:
                    if best is None or net.prefixlen > best[0].prefixlen:
                        best = (net, zid)
            if best:
                a["zone"] = best[1]
                n += 1
        return n

    def infer_levels(self):
        """Completa el nivel Purdue de activos (por tipo) y de zonas (por sus activos)."""
        for a in self.assets.values():
            if _empty(a.get("level")):
                lvl = purdue.infer_level(a.get("type"))
                if lvl is not None:
                    a["level"] = lvl
        for zid, z in self.zones.items():
            if z.get("purdue"):
                continue
            levels = [a["level"] for a in self.assets.values()
                      if a.get("zone") == zid and not _empty(a.get("level"))]
            if levels:
                z["purdue"] = purdue.level_text(Counter(levels).most_common(1)[0][0])
                z["purdue_inferred"] = True

    # -- validación y persistencia ---------------------------------------------
    def check_shapes(self):
        """Verifica los tipos de lo que cargaron los importadores. Lanza ModelError si algo no cierra."""
        _check_shapes({"meta": self.meta, "zones": list(self.zones.values()),
                       "assets": list(self.assets.values()), "conduits": self.conduits,
                       "flows": list(self.flows.values())})
        for table in (self.zones, self.assets, self.flows):
            if not all(isinstance(k, str) for k in table):
                raise ModelError("modelo mal formado: los ids deben ser texto")

    def validate(self):
        problems = []
        for aid, a in self.assets.items():
            if a.get("zone") and a["zone"] not in self.zones:
                problems.append(f"El activo {aid} usa una zona inexistente: {a['zone']}")
        for fid, f in self.flows.items():
            for end in ("src", "dst"):
                if f[end] not in self.assets:
                    problems.append(f"El flujo {fid} referencia un activo inexistente: {f[end]}")
        for c in self.conduits:
            for end in ("from", "to"):
                if c[end] not in self.zones:
                    problems.append(f"El conducto {c['id']} referencia una zona inexistente: {c[end]}")
        for zid, z in self.zones.items():
            for cidr in z.get("cidrs", []):
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    problems.append(f"La zona {zid} tiene una subred inválida: {cidr}")
        from .grid import check_process
        problems += [f"process: {p}" for p in check_process(self.process, set(self.assets))]
        from .functions import check_functions
        flow_keys = {f"{f['src']}>{f['dst']}:{f['port']}" for f in self.flows.values()}
        problems += [f"funciones: {p}" for p in check_functions(self.functions, set(self.assets), flow_keys)]
        return problems

    def to_dict(self):
        def ipkey(a):
            try:
                return (0, tuple(int(x) for x in a["ip"].split(".")), a["id"])
            except Exception:
                return (1, (), a["id"])
        return {"schema": SCHEMA, "meta": self.meta, "zones": list(self.zones.values()),
                "assets": sorted(self.assets.values(), key=ipkey), "conduits": self.conduits,
                "flows": sorted(self.flows.values(), key=lambda f: f["id"]),
                "process": self.process,
                "functions": [self.functions[k] for k in sorted(self.functions)],
                **({"detections": self.detections} if self.detections["rules"] else {}),
                **({"physical": self.physical} if self.physical["invariants"] else {}),
                **({} if _access_empty(self.remote_access) else {"remote_access": self.remote_access}),
                **({} if _actions_empty(self.actions) else {"actions": self.actions}),
                **({} if _incidents_empty(self.incidents) else {"incidents": self.incidents}),
                **({} if _risk_empty(self.risk) else {"risk": self.risk})}

    def save(self, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
            f.write("\n")

    @classmethod
    def load(cls, path):
        return cls(read_json(path))
