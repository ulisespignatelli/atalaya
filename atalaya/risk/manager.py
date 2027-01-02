"""Política y fotos del índice de riesgo. Todas las funciones reciben la hora (`now`)."""
from .store import MAX_LABEL, MAX_SNAPSHOTS, RiskError, normalize


def import_config(model, cfg, now=None):
    """Carga la política desde un archivo `atalaya.risk/1`. No toca las fotos. Devuelve la política."""
    if not isinstance(cfg, dict) or cfg.get("schema") != "atalaya.risk/1":
        raise RiskError("el archivo debe ser un objeto con schema 'atalaya.risk/1'")
    extra = set(cfg) - {"schema", "policy"}
    if extra:
        raise RiskError("campos desconocidos: " + ", ".join(sorted(str(k)[:30] for k in extra)[:5]))
    model.risk = normalize({"policy": cfg.get("policy"), "snapshots": model.risk["snapshots"]})
    return model.risk["policy"]


def snapshot(model, info, now, by="", label=""):
    """Guarda una foto del índice actual. `info` es el resultado de `score.build`."""
    if not isinstance(label, str) or len(label) > MAX_LABEL:
        raise RiskError(f"la etiqueta admite hasta {MAX_LABEL} caracteres")
    snaps = model.risk["snapshots"]
    if snaps and now < snaps[-1]["ts"]:
        raise RiskError("la hora es anterior a la última foto: el reloj retrocedió")
    if len(snaps) >= MAX_SNAPSHOTS:
        raise RiskError(f"se alcanzó el máximo de {MAX_SNAPSHOTS} fotos")
    snap = {"ts": float(now), "index": info["index"], "components": {c["id"]: c["value"] for c in info["components"]},
            "zones": dict(info["zones"]), "cost": None if info["cost"] is None else info["cost"]["amount"], "label": label, "by": by}
    model.risk = normalize({"policy": model.risk["policy"], "snapshots": snaps + [snap]})
    return snap
