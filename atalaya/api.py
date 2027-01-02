"""API HTTP de solo lectura para el frontend.

Es un extra opcional (`pip install "atalaya[api]"`): el núcleo de Atalaya sigue sin dependencias.

Principios de seguridad:
  * Solo lectura. Únicamente métodos GET (y HEAD/OPTIONS para CORS). Nada se escribe en el modelo,
    no se suben archivos, no se ejecuta nada del lado del servidor a partir de lo que mande el cliente.
  * El modelo y los resultados se calculan una sola vez al arrancar. Cada pedido solo serializa.
  * Escucha en 127.0.0.1 por defecto y valida el encabezado Host (defensa contra DNS rebinding).
  * CORS cerrado: solo los orígenes que se indiquen, sin credenciales, solo GET.
  * Cabeceras de seguridad en todas las respuestas y sin documentación interactiva salvo que se pida.
  * Los parámetros se acotan (largo, cantidad, caracteres) y los errores no filtran rutas ni trazas.
"""
import re

from . import __version__
from .render import results_payload
from .runbook import build_scenario, render_runbook
from .engines import run_engines

MAX_ITEMS = 25
MAX_LEN = 120
_ID = re.compile(r"^[^\x00-\x1f\x7f]{1,%d}$" % MAX_LEN)

_ORIGIN = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?$")
DEFAULT_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
DEFAULT_HOSTS = ("localhost", "127.0.0.1", "[::1]", "testserver")

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-site",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


def _require():
    try:
        import fastapi  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depende del entorno
        raise RuntimeError('falta FastAPI: instalá el extra con pip install "atalaya[api]"') from exc


def _ids(values, field):
    """Valida una lista de ids recibidos por query string."""
    from fastapi import HTTPException
    values = list(values or [])
    if len(values) > MAX_ITEMS:
        raise HTTPException(status_code=422, detail=f"demasiados valores en {field} (máximo {MAX_ITEMS})")
    for v in values:
        if not _ID.match(v):
            raise HTTPException(status_code=422, detail=f"valor inválido en {field}")
    return values


def create_app(model, origins=DEFAULT_ORIGINS, hosts=DEFAULT_HOSTS, docs=False):
    """Arma la aplicación a partir de un modelo ya cargado y validado."""
    _require()
    origins = DEFAULT_ORIGINS if origins is None else tuple(origins)
    for o in origins:
        if not _ORIGIN.match(o):
            raise RuntimeError(f"origen CORS inválido: {o!r} (se espera http(s)://host[:puerto], sin comodines)")
    from fastapi import FastAPI, HTTPException, Query, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.middleware.trustedhost import TrustedHostMiddleware
    from fastapi.responses import JSONResponse

    results = run_engines(model)
    payload = results_payload(model, results)
    plant = model.to_dict()
    plant.pop("process", None)  # la red eléctrica completa ya viaja resumida en los resultados
    plant.pop("physical", None)  # idem: los episodios viajan como hallazgos
    plant.pop("risk", None)
    plant.pop("incidents", None)  # personas, notas y auditoría de los casos
    plant.pop("actions", None)  # idem: personas, aprobaciones y auditoría de las acciones
    plant.pop("remote_access", None)  # personas, aprobaciones y auditoría no se exponen: viajan resumidas en los resultados
    plant.pop("detections", None)  # las alertas viajan agrupadas como hallazgos en /api/results
    problems = list(model.validate())

    app = FastAPI(title="Atalaya API", version=__version__, docs_url="/docs" if docs else None,
                  redoc_url=None, openapi_url="/openapi.json" if docs else None)
    app.add_middleware(CORSMiddleware, allow_origins=list(origins), allow_credentials=False,
                       allow_methods=["GET"], allow_headers=[], max_age=600)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(hosts))

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response

    @app.exception_handler(Exception)
    async def unexpected(_request, _exc):
        return JSONResponse({"detail": "error interno"}, status_code=500)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/plant")
    def get_plant():
        return {"plant": plant, "problems": problems}

    @app.get("/api/results")
    def get_results():
        return payload

    @app.get("/api/runbook")
    def get_runbook(zone: list[str] = Query(default=[]), asset: list[str] = Query(default=[]),
                    shutdown: list[str] = Query(default=[]), outside: bool = False):
        zones, assets, down = _ids(zone, "zone"), _ids(asset, "asset"), _ids(shutdown, "shutdown")
        try:
            scenario = build_scenario(model, zones=zones, assets=assets, shutdown=down, outside=outside)
        except ValueError:
            raise HTTPException(status_code=404, detail="escenario inválido: algo no existe en el modelo "
                                                        "o no hay nada que aislar")
        return {"label": scenario.label, "markdown": render_runbook(model, scenario)}

    return app
