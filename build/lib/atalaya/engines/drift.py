"""Motor de deriva: contrasta lo declarado (inventario, reglas) con lo observado (capturas)."""
from . import Engine, Finding, flow_key, register

_OBSERVED_PREFIXES = ("captura:", "otscope:")
REF_INV = "IEC 62443-2-1 (inventario de activos)"


def _declared_asset(a):
    return any(not s.startswith(_OBSERVED_PREFIXES) for s in a.get("sources", []))


@register
class Drift(Engine):
    name = "drift"
    title = "Deriva: declarado frente a observado"

    def run(self, model):
        flows = list(model.flows.values())
        has_obs = any(f["observed"] for f in flows)
        has_decl = any(f["declared"] for f in flows) or any(_declared_asset(a) for a in model.assets.values())
        if not (has_obs and has_decl):
            return []
        out = []

        unknown = {aid for aid, a in model.assets.items() if not _declared_asset(a)}
        for aid in sorted(unknown):
            a = model.assets[aid]
            sent = [f for f in flows if f["src"] == aid and f["observed"]]
            writes = sum(f["state_changing"] for f in sent)
            keys = [flow_key(f) for f in flows if aid in (f["src"], f["dst"]) and f["observed"]]
            sev = "high" if writes else "medium"
            extra = f" Envió {writes} orden(es) que cambian estado." if writes else ""
            out.append(Finding(
                f"drift:unknown-asset:{aid}", sev, "Equipo observado que no está en el inventario",
                f"{aid} ({a.get('ip', '?')}) aparece en el tráfico pero no figura en el inventario "
                f"declarado.{extra}", assets=[aid], flows=keys, refs=[REF_INV]))

        for f in sorted(flows, key=lambda x: x["id"]):
            if not f["observed"] or f["declared"] or f["src"] in unknown or f["dst"] in unknown:
                continue
            sev = "high" if f["state_changing"] and f["answered"] else "medium"
            fn = ", ".join(f["functions"]) or "sin funciones identificadas"
            out.append(Finding(
                f"drift:undeclared-flow:{flow_key(f)}", sev, "Flujo observado que no está declarado",
                f"{f['src']} → {f['dst']} {f.get('protocol') or ''}/{f['port']} ({fn}) aparece en "
                "la captura pero no en las reglas ni en la arquitectura declaradas.",
                assets=[f["src"], f["dst"]], flows=[flow_key(f)], refs=[REF_INV]))

        silent = [f for f in flows if f["declared"] and not f["observed"]]
        if silent:
            names = [f"{f['src']}→{f['dst']}:{f['port']}" for f in silent]
            out.append(Finding(
                "drift:silent-flows", "info", "Flujos declarados sin tráfico en la captura",
                f"{len(silent)} flujo(s) permitidos no aparecen en la captura analizada: "
                f"{', '.join(names[:8])}{'…' if len(names) > 8 else ''}. Pueden ser reglas "
                "obsoletas o tráfico que ocurre fuera de la ventana capturada.",
                assets=sorted({f["src"] for f in silent} | {f["dst"] for f in silent}),
                flows=[flow_key(f) for f in silent], refs=[REF_INV]))
        return out
