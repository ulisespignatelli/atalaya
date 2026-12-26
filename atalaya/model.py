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


class Model:
    def __init__(self, data=None):
        d = data or {}
        if d and d.get("schema") != SCHEMA:
            raise ModelError(f"esquema no soportado: {d.get('schema')!r} (se esperaba {SCHEMA})")
        try:
            self.meta = dict(d.get("meta", {}))
            self.zones = {z["id"]: dict(z) for z in d.get("zones", [])}
            self.assets = {a["id"]: dict(a) for a in d.get("assets", [])}
            self.conduits = [dict(c) for c in d.get("conduits", [])]
            self.flows = {f["id"]: dict(f) for f in d.get("flows", [])}
            self.process = d.get("process")
            self._ip, self._fkey = {}, {}
            self._reindex()
        except (KeyError, TypeError, AttributeError) as exc:
            raise ModelError(f"modelo mal formado: {exc!r}") from exc

    # -- índices ----------------------------------------------------------------
    @staticmethod
    def _key(f):
        return (f["src"], f["dst"], int(f.get("port") or 0), f.get("transport", "tcp"))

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

    def zone_of(self, aid):
        return self.assets.get(aid, {}).get("zone") or None

    # -- conductos y flujos -----------------------------------------------------
    def add_conduit(self, from_zone, to_zone, port=0, protocol="", purpose="", id=None):
        sig = (from_zone, to_zone, int(port or 0), protocol.lower())
        for c in self.conduits:
            if (c["from"], c["to"], int(c.get("port") or 0), c.get("protocol", "").lower()) == sig:
                return c["id"]
        cid = id or f"C{len(self.conduits) + 1}"
        self.conduits.append({"id": cid, "from": from_zone, "to": to_zone,
                              "protocol": protocol, "port": int(port or 0), "purpose": purpose})
        return cid

    def find_conduit(self, zs, zd, port):
        """Conducto de zs a zd que cubre el puerto (puerto 0 = cualquiera)."""
        for c in self.conduits:
            if c["from"] != zs or c["to"] != zd:
                continue
            cp = int(c.get("port") or 0)
            if cp == 0 or int(port or 0) == 0 or cp == int(port):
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
        key = (src, dst, int(port or 0), transport)
        fid = self._fkey.get(key)
        if fid is None:
            fid = flow_id if flow_id and flow_id not in self.flows else self._next_flow_id()
            self.flows[fid] = {
                "id": fid, "src": src, "dst": dst, "protocol": "", "port": int(port or 0),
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
                "process": self.process}

    def save(self, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
            f.write("\n")

    @classmethod
    def load(cls, path):
        try:
            with open(path, encoding="utf-8") as f:
                return cls(json.load(f))
        except json.JSONDecodeError as exc:
            raise ModelError(f"JSON inválido en {path}: {exc}") from exc
