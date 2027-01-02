# Arquitectura de Atalaya

## Principio

**Un modelo, muchos motores.** Las entradas (importadores) llenan el modelo de planta; los motores lo leen y devuelven hallazgos; el informe junta todo. Ningún motor habla con otro: se coordinan a través del modelo.

```
importadores ──▶  MODELO DE PLANTA  ──▶  motores ──▶ hallazgos ──▶ informe / JSON
(evidencia)        atalaya.plant/1       (simular, detectar, ...)
```

## Esquema `atalaya.plant/1`

Un archivo JSON con estas claves de primer nivel:

| Clave | Contenido |
|---|---|
| `schema` | Siempre `"atalaya.plant/1"`. Un archivo con otro valor se rechaza |
| `meta` | `name`, y `captures`: lista con archivo, inicio, fin y cantidad de paquetes de cada captura importada |
| `zones` | Lista de zonas |
| `assets` | Lista de activos |
| `conduits` | Lista de conductos permitidos entre zonas |
| `flows` | Lista de flujos de comunicación |
| `functions` | Qué hace la planta y de qué depende (etapa 3). Lista, vacía si no se declaró. Ver [Funciones](#funciones-functions) |
| `process` | El proceso físico: red eléctrica y qué opera cada activo (etapa 2). `null` si no se definió. Ver [Proceso físico](#proceso-físico-process) |

### Zona

| Campo | Notas |
|---|---|
| `id` | Obligatorio y único |
| `name`, `short`, `description` | Texto libre |
| `purdue` | Texto como `"Nivel 4"`, `"Niveles 1-2"`, `"Nivel 3.5"` o `"Terceros"`. Se convierte a un rango numérico (para rangos, el nivel más alto; terceros = 5) |
| `purdue_inferred` | `true` si el nivel se dedujo de los activos y no lo declaró nadie |
| `cidrs` | Subredes de la zona. Sirven para ubicar activos que no tienen zona (gana el prefijo más largo) |

### Activo

| Campo | Notas |
|---|---|
| `id` | Obligatorio y único |
| `ip`, `mac`, `vendor`, `name`, `type`, `notes` | `vendor` se estima por el prefijo MAC y es de mejor esfuerzo |
| `zone` | Id de zona. Si falta, se intenta por subred |
| `level` | Nivel Purdue. Si falta, se deduce del `type` |
| `criticality` | `high`, `medium` o `low`, si el dato viene de un inventario |
| `protocols`, `role_guess` | Los completa la captura |
| `sources` | De dónde salió cada dato, por ejemplo `arquitectura:a.json`, `captura:x.pcap` |

### Conducto

`id`, `from`, `to` (ids de zona), `protocol`, `port` (0 = cualquier puerto) y `purpose`. La dirección importa: un conducto de A a B no autoriza B a A.

### Flujo

| Campo | Notas |
|---|---|
| `id`, `src`, `dst` | `src` es el cliente (quien inicia) y `dst` el servidor |
| `protocol`, `port`, `transport` | `port` 0 significa desconocido |
| `declared` / `observed` | De dónde sale la evidencia. Un flujo puede ser las dos cosas |
| `answered` | Solo observado: `false` si hubo intentos pero el servidor nunca respondió (probable sondeo) |
| `state_changing`, `functions` | Cantidad de órdenes que cambian estado (escritura, operate, stop, descarga) y el detalle por función |
| `external_findings` | Hallazgos de herramientas externas, como OTScope, asociados al flujo |
| `sources` | Archivos de los que salió |

La identidad de un flujo es `(src, dst, port, transport)`. Importar la misma evidencia dos veces no lo duplica.

## Proceso físico (`process`)

Lo importa `atalaya import process proceso.json`. Es opcional: sin él, el motor `consequence` no corre y el resto funciona igual.

| Campo | Contenido |
|---|---|
| `kind` | `"power"` (la única soportada) |
| `grid` | `{"builtin": "cigre_mv"}` (también `case9`, `case14`, `example_simple`), una red propia `atalaya.grid/1` en línea, o `{"file": "red.json"}` al importar (se lee y se incrusta, así el modelo queda autocontenido) |
| `bindings` | Lista de `{"asset", "trips", "note"}`. `trips` son los elementos que el activo puede abrir, como `"line:L1"` o `"load:bombeo-1"`. Tipos: `line`, `trafo`, `load`, `sgen`. Se resuelven por nombre y, si no, por índice |
| `limits` | `vm_min` (0.95), `vm_max` (1.05) y `loading_max` (100, en %). Definen qué es una violación |
| `assumptions` | `max_hops` (3), `same_zone` (true) y `conduits` (true): cómo se calcula el alcance de un equipo comprometido |
| `entries` | Activos que se tratan como puntos de entrada además de los detectados |

La red propia (`atalaya.grid/1`) tiene `buses` (`id`, `vn_kv`), `ext_grids` (`bus`), `trafos` (`hv`, `lv`, `sn_mva`, `vn_hv_kv`, `vn_lv_kv`, `vk_percent`, `vkr_percent`), `lines` (`from`, `to`, `length_km`, `r_ohm_per_km`, `x_ohm_per_km`, `c_nf_per_km`, `max_i_ka`), `loads` y `sgens` (`bus`, `p_mw`, `q_mvar`). Todo elemento necesita un `id` único. Hay un ejemplo completo en `atalaya/demo.py`.

**Por qué no se aceptan archivos de pandapower.** Su JSON puede instanciar clases a partir de nombres que trae el propio archivo. Una herramienta de seguridad no debe deserializar datos no confiables, así que Atalaya solo lee la descripción propia, que es solo datos.

**Cómo se calcula el alcance.** Un equipo alcanza a otro por un flujo (declarado u observado), por un conducto entre sus zonas o por estar en la misma zona. Se sigue hasta `max_hops` saltos. Es un peor caso: no considera filtrado por protocolo ni credenciales, así que sirve como techo.

## Funciones (`functions`)

Lo importa `atalaya import functions funciones.json` (una lista, o `{"functions": [...]}`). Es opcional: sin funciones, el motor `isolation` no corre.

| Campo | Contenido |
|---|---|
| `id` | Obligatorio, único, hasta 64 caracteres |
| `name`, `fallback_note` | Texto de hasta 500 caracteres |
| `criticality` | `high`, `medium` (por defecto) o `low` |
| `requires.assets` | Equipos que tienen que estar encendidos. Solo fallan si se apagan |
| `requires.flows` | Comunicaciones (`origen>destino:puerto`) que tienen que estar intactas. Fallan si se cortan |
| `manual_fallback` | `true` si se puede seguir operando a mano cuando falla la parte remota |
| `depends_on` | Funciones que tienen que estar de pie primero |
| `rto_minutes`, `recovery_minutes` | Tiempo objetivo y tiempo propio de recuperación, entre 0 y 1.000.000 |

**Escenarios.** Un escenario define un grupo aislado (zonas y equipos) y equipos apagados. Se cortan los flujos que cruzan el límite del grupo y los que tocan un equipo apagado; los que quedan dentro del grupo siguen. Un equipo aislado sigue funcionando en local; solo falla una función si el equipo se apaga.

**Estados.** Sin fallas propias: *ok*. Con una falla: *degradada* si hay `manual_fallback`, *perdida* si no. Una dependencia perdida deja a la función perdida, salvo que tenga respaldo manual (entonces degradada); una dependencia degradada la deja al menos degradada.

**Recuperación.** Orden topológico por `depends_on`. La función queda lista en `recovery_minutes` más lo que tarde la dependencia más lenta (lo independiente se recupera en paralelo). Se compara con `rto_minutes`. Un ciclo de dependencias no tiene orden válido y se informa.

**Runbook.** `atalaya runbook` arma un Markdown a partir de un escenario. Es solo texto: no ejecuta nada, y todo lo que viene del modelo se escapa antes de escribirlo.

## Validación de entradas

Los archivos son entrada no confiable. El modelo comprueba el tipo de cada campo al cargarse (`Model.load`) y al terminar cada importación (`Model.check_shapes`), los puertos van de 0 a 65535, los números de la red eléctrica tienen que ser finitos y positivos donde corresponde, y hay topes de tamaño. Todo error sale como `ModelError` con un mensaje claro. `tests/fuzz.py` lo comprueba con archivos corruptos y `tests/test_hardening.py` guarda como regresión cada fallo que encontró.

## Reglas de fusión

- **Lo primero que se carga gana.** Si importás la arquitectura declarada antes que la captura, un dato observado nunca pisa uno declarado; solo completa lo que falta. Las listas (`protocols`, `sources`, `cidrs`) se unen.
- Los activos se identifican por **IP** y, si no tienen, por **id**. Así una captura y un inventario que hablan del mismo equipo se funden en uno.
- Los ids de hallazgo se derivan de las claves (por ejemplo `seg:noconduit:hmi>plc-1:502`), no de contadores, para poder compararlos entre corridas.

## Agregar un motor

1. Crear `atalaya/engines/mi_motor.py`:

```python
from . import Engine, Finding, flow_key, register

@register
class MiMotor(Engine):
    name = "mi-motor"            # se usa en `atalaya run -e mi-motor`
    title = "Qué revisa"

    def run(self, model):
        out = []
        for f in model.flows.values():
            if ...:
                out.append(Finding(
                    f"mi:{flow_key(f)}",   # id estable
                    "medium",              # high | medium | low | info
                    "Título corto",
                    "Detalle con los datos concretos.",
                    assets=[f["src"], f["dst"]],
                    flows=[flow_key(f)],   # el mapa lo resalta
                    refs=["IEC 62443-3-3 SR 5.1"]))
        return out
```

2. Importarlo al final de `atalaya/engines/__init__.py` (`from . import consequence, drift, isolation, segmentation, mi_motor`).
3. Agregar pruebas en `tests/`. Cada motor debe tener al menos un caso limpio (sin hallazgos) y uno con hallazgos.

Si el motor produce datos que no son hallazgos (una tabla, un ranking), devolvé un `FindingList` y poné los datos en `.extra`: se guardan en `results.json` y el informe los puede dibujar (así lo hace `consequence`). Si usa una dependencia opcional, importala adentro de `run` y devolvé un hallazgo informativo cuando falte.

Un motor **no debe modificar el modelo**. Si necesita datos derivados, los calcula adentro o los pide a un importador.

## Agregar un importador

Una función `importar(ruta, modelo) -> list[str]` en `atalaya/importers/` que use `upsert_zone`, `upsert_asset`, `upsert_flow` o `add_conduit` y devuelva avisos (lo que se omitió y por qué). Ante un archivo mal formado, debe lanzar `ModelError`.

## Qué sigue

| Etapa | Qué agrega al modelo |
|---|---|
| 2. Consecuencias (hecha) | `process`: red eléctrica y el vínculo entre activos y elementos físicos. Ver arriba |
| 3. Aislamiento (hecha) | `functions`: dependencias, respaldo manual y tiempos de recuperación. Aislar es una operación sobre el modelo. Ver arriba |
| 4. Reglas como código (hecha) | `detections`: reglas aplicadas, alertas y capturas analizadas. Ver [REGLAS.md](REGLAS.md) |
| 5. Detección por proceso (hecha) | `physical`: invariantes evaluadas, episodios y medición con etiquetas. Ver [PROCESO-FISICO.md](PROCESO-FISICO.md) |
| 6. Cobertura (hecha) | Se calcula a partir del modelo (`detections`, `physical`, flujos, proceso). Ver [COBERTURA.md](COBERTURA.md) |
| 7. Acceso remoto (hecha) | Bloque `remote_access` del modelo (política, personas, solicitudes, sesiones, eventos). Ver [ACCESO-REMOTO.md](ACCESO-REMOTO.md) |
| 7b. Acciones (hecha) | Bloque `actions` del modelo (política con autonomía por zona, personas, acciones, eventos). Ver [ACCIONES.md](ACCIONES.md) |
| 8. Incidentes (hecha) | Se calculan a partir de `detections.alerts`; solo se guarda el caso en el bloque `incidents` (estado, responsable, notas, eventos). Ver [INCIDENTES.md](INCIDENTES.md) |
| 9. Riesgo (hecha) | Se calcula a partir de los demás motores; solo se guarda la política y las fotos de tendencia en el bloque `risk`. Ver [RIESGO.md](RIESGO.md) |

Cada etapa agrega datos al modelo y motores que lo leen. Cambios que rompan el esquema suben la versión (`atalaya.plant/2`).

## API y frontend

`atalaya/api.py` arma una aplicación FastAPI a partir de un modelo ya cargado: corre los motores una vez, guarda la salida de `results_payload` y la sirve por GET. No tiene estado ni escribe nada. El comando `atalaya serve` la levanta con uvicorn. Es un extra (`pip install "atalaya[api]"`) para que el núcleo siga sin dependencias.

El frontend (`atalaya-frontend`, React + Vite + TypeScript) es otro repositorio. Valida cada respuesta contra tipos estrictos antes de mostrarla y trata todo texto del modelo como no confiable. Cuando se sumen escritura, usuarios y roles (etapa 10), la API tendrá que incorporar autenticación, autorización y registro de auditoría antes de aceptar ningún cambio.
