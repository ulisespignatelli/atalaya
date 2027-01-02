# Atalaya: documentación técnica

Versión 0.10.0. Plataforma de seguridad OT defensiva: nunca escanea ni envía tráfico, y trabaja siempre sobre archivos (capturas, inventarios, configuraciones). Desde la etapa 7b tiene un marco de acciones, pero solo en modo laboratorio: registra el cambio y no toca ningún equipo. Los datos de la demo son ficticios.

## 1. Idea de diseño

**Un modelo de planta y muchos motores.** Todo lo que Atalaya sabe de una planta vive en un único modelo (`atalaya.plant/1`): zonas, activos, conductos, flujos, funciones, proceso físico y detecciones. Los importadores llenan el modelo; los motores lo leen y devuelven hallazgos (`Finding`). Agregar una capacidad nueva es agregar datos al modelo y un motor que los lea, sin tocar el resto.

```
 archivos (PCAP, CSV, JSON)                         informe HTML
        │                                           API (solo lectura) ─► frontend React
   importadores ──► MODELO ──► motores ──► hallazgos ─► runbook Markdown
                      ▲          segmentation · drift · consequence · isolation · detection
        reglas (JSON) ┘
```

Principios que se aplican en todas las etapas:

- **Núcleo sin dependencias** (Python ≥ 3.9). Lo opcional va en extras: `consequence` (pandapower), `api` (FastAPI, uvicorn), `test` (httpx2).
- **Toda entrada es no confiable.** Un único lector JSON con tope de tamaño y de anidado, tipos validados al cargar, rangos y topes en puertos, cantidades y listas.
- **Nada se ejecuta ni se deserializa con código.** No hay `pickle`, `eval`, `exec` ni `subprocess`. Atalaya no abre archivos de pandapower, porque su JSON puede instanciar clases.
- **Salidas escapadas.** El informe HTML usa CSP estricta y el runbook Markdown escapa todo lo que viene del modelo.
- **Verificación continua.** `bandit`, fuzzing (`tests/fuzz.py`) y 144 tests en CI. Cada fallo que encontró el fuzzing quedó como test de regresión.

## 2. Mapa del código

| Ruta | Responsabilidad |
|---|---|
| `atalaya/model.py` | Modelo de planta: carga, validación, `upsert_*`, `asset_at(ip)`, `to_dict`. Envuelve los errores de detección como `ModelError` |
| `atalaya/capture/` | Lector PCAP/PCAPNG (`pcap.py`), reconocimiento de protocolos industriales y funciones (`protocols.py`), fabricantes por MAC (`oui.py`) |
| `atalaya/importers/` | Arquitectura de referencia, CSV de activos y reglas de firewall, informe de OTScope, capturas, funciones y proceso |
| `atalaya/purdue.py` | Niveles Purdue y saltos entre ellos |
| `atalaya/grid.py` | Red eléctrica en formato propio de solo datos (`atalaya.grid/1`) y puente opcional a pandapower |
| `atalaya/functions.py` | Funciones de la planta, dependencias, RTO, respaldo manual |
| `atalaya/engines/` | `segmentation`, `drift`, `consequence`, `isolation`, `detection` y el registro de motores (`@register`) |
| `atalaya/detect/` | **Etapa 4**: eventos, reglas, ejecución, almacenamiento y pruebas |
| `atalaya/rules/` | **Etapa 4**: 7 reglas incluidas y sus capturas de prueba |
| `atalaya/process/` | **Etapa 5**: series CSV, invariantes físicas, evaluación, aprendizaje, almacenamiento y datos sintéticos |
| `atalaya/invariants/` | **Etapa 5**: invariantes de la demo (alimentador ficticio) |
| `atalaya/coverage/` | **Etapa 6**: catálogo de técnicas, análisis de cobertura y sugerencias |
| `atalaya/runbook.py` | Runbook de contención en Markdown |
| `atalaya/render.py` | Informe HTML autocontenido (ES/EN) |
| `atalaya/api.py` | API FastAPI de solo lectura |
| `atalaya/cli.py` | Comandos: `import`, `run`, `demo`, `runbook`, `serve`, `detect`, `rules`, `physics`, `coverage` |
| `tests/` | 197 tests, fuzzing y pruebas de endurecimiento |
| `tools/make_rule_fixtures.py` | Genera de forma determinista las capturas de las reglas |

## 3. Etapas 1 a 3 (resumen funcional)

**Etapa 1, modelo y entradas.** Esquema `atalaya.plant/1` con evidencia por dato (declarado u observado, y de qué archivo). Motor `segmentation`: flujos entre zonas sin conducto, accesos de IT o terceros directo a la planta, IP públicas en tráfico industrial, activos sin zona. Motor `drift`: equipos no inventariados, flujos observados no declarados y flujos declarados que nunca aparecen.

**Etapa 2, consecuencias.** Vincula cada activo con elementos de la red eléctrica. Simula la pérdida de control de cada equipo y resuelve el flujo de potencia (pandapower) para calcular MW sin servicio, sobrecargas y tensiones fuera de rango. Desde cada equipo expuesto calcula el alcance y simula tomarlos a la vez. El resultado es un techo, no un pronóstico: asume movimiento lateral sin fricción.

**Etapa 3, aislamiento y recuperación.** Modela qué hace la planta y qué necesita cada función. Simula aislar IT y terceros, una zona o un equipo, y clasifica cada función como sigue, degradada (operación manual) o perdida. Calcula el orden de recuperación por dependencias, la ruta crítica y si se llega al RTO. `atalaya runbook` lo emite en Markdown (solo texto).

**API y frontend.** `atalaya serve` expone `GET /api/health`, `/api/plant`, `/api/results` y `/api/runbook`. Escucha en 127.0.0.1, valida `Host`, CORS cerrado, sin credenciales, cabeceras de seguridad y errores genéricos. El frontend (`atalaya-frontend`, React + Vite + TypeScript) valida cada respuesta contra tipos estrictos (`guards.ts`), no usa `dangerouslySetInnerHTML` y corre con CSP estricta.

## 4. Etapa 4: detección como código para OT

### 4.1 Qué resuelve

Permite escribir detecciones como archivos de datos, versionarlas en git, revisarlas como código y **probarlas** contra capturas. Una regla sin pruebas no pasa `rules test`. El objetivo es que cada regla demuestre que alerta cuando debe y que no alerta con tráfico normal.

### 4.2 Flujo

```
captura.pcap ─► iter_events ─► Event ─► Rule.matches(ev, Context) ─► run_rules ─► alertas
                                                                          │
                                  model.detections ◄── store.normalize ◄──┘
                                          │
                              engine detection ─► Findings ─► informe · API · frontend
```

### 4.3 Módulos

**`detect/events.py`.** `iter_events(path)` recorre una captura y produce `Event` (ts, tipo, IPs, puerto, transporte, protocolo, función, `state_changing`, `critical`, capturas). Reglas de extracción:
- Solo mensajes cliente→servidor de protocolos OT conocidos (donde viajan las órdenes).
- Los SYN sin ACK son eventos `connect`, para detectar sondeos.
- Tope `MAX_EVENTS` = 5.000.000 por ejecución.

**`detect/rules.py`.** Define y valida el lenguaje.
- `parse_rule`, `load_rule_file`, `load_rules(dir)`; error propio `RuleError` (subclase de `ModelError`, así el CLI sale con código 2 y mensaje claro).
- Validación estricta: claves desconocidas son error, con sugerencia "¿quisiste decir?"; el nombre de función se verifica contra las tablas del protocolo; el `id` cumple `^[a-z0-9][a-z0-9._-]{0,63}$`; topes de largo (300), listas (100), pruebas (20), reglas (500) y tamaño de archivo (256 KB).
- `Selector` resuelve origen/destino: `asset`, `not_asset`, `zone`, `not_zone`, `unknown`, `public`, `cidr`, `not_cidr`. Los que consultan el inventario marcan la regla con `needs_model`.
- `Condition` evalúa un evento: `event`, `protocol`, `function`, `state_changing`, `critical`, `port`, `transport`, `src`, `dst` y `any_of`.
- `Context.info(ip)` resuelve activo, zona (la del activo o por CIDR más específico), si está declarado y si es IP pública.
- Corrección que halló el fuzzing: `Condition._protocol` lanzaba `TypeError` ante una lista o diccionario (no hashable); ahora valida `isinstance(v, str)` y falla como error de regla.

**`detect/run.py`.** `run_rules(rules, captures, model=None)` devuelve `{rules, alerts, captures, events, suppressed}`.
- Sin umbral: deduplica por (origen, destino, puerto, función) durante `suppress_s` (60 s por defecto) y cuenta las repeticiones en la misma alerta.
- Con umbral (`count` en `window_s`, agrupado por `src|dst|function|port`): ventana deslizante con `deque`; alerta una vez por ráfaga y vacía la ventana.
- Topes de memoria: 200 alertas por regla, 5.000 en total, 20.000 grupos. Lo que excede se cuenta en `suppressed` y se informa.
- Si hay reglas que necesitan modelo y no se dio uno, lanza `ValueError` con la lista.

**`detect/store.py`.** `normalize(d)` valida y recorta lo guardado en `model.detections` (reglas, alertas, capturas): tipos, números finitos, cada alerta debe citar una regla existente, cadenas truncadas. Lanza `DetectionError`. Se aplica al cargar un modelo, de modo que un modelo manipulado no llega a los motores ni al informe.

**`detect/testing.py`.** `run_rule_tests(rules, dir)` ejecuta las pruebas de cada regla. Exige al menos un caso positivo y uno negativo. `safe_join` confina las rutas: rechaza absolutas, `..`, `:`, NUL y escapes por enlaces simbólicos (compara `realpath`), y limita el tamaño (64 MB capturas, 8 MB modelos).

**`engines/detection.py`.** Convierte alertas en hallazgos. Agrupa por (regla, IP de origen) para que un equipo no genere cien hallazgos; id `det:<regla>:<ip>`. Agrega `det:suppressed` (info) si hubo omisiones. `extra` (`kind: "detection"`) lleva el resumen por regla que usan el informe, la API y el frontend.

**`cli.py`.** `detect CAPTURAS... [-m modelo] [-r reglas]` guarda las alertas en el modelo. `rules validate [dir]` y `rules test [dir]`. Sin `-r` usa las reglas incluidas.

### 4.4 Formato de regla (`atalaya.rule/1`)

```json
{
  "schema": "atalaya.rule/1",
  "id": "modbus-write-burst",
  "title": "Ráfaga de escrituras Modbus",
  "severity": "medium",
  "match": {"protocol": "modbus", "state_changing": true},
  "threshold": {"count": 5, "window_s": 10, "group_by": ["src", "dst"]},
  "tests": [
    {"name": "seis escrituras en dos segundos", "capture": "captures/modbus-burst.pcap",
     "expect": {"alerts": 1, "src": ["10.10.1.50"]}},
    {"name": "operación normal", "capture": "captures/benign.pcap", "expect": {"alerts": 0}}
  ]
}
```

Guía completa en [REGLAS.md](REGLAS.md). Elegí JSON y no YAML para mantener cero dependencias y evitar los riesgos de cargadores YAML.

### 4.5 Reglas incluidas

| Regla | Severidad | Qué detecta |
|---|---|---|
| `ot-critical-function-outside-engineering` | alta | Función crítica (parada, reinicio, descarga de programa) desde un origen que no es la estación de ingeniería |
| `modbus-write-from-unknown-host` | alta | Escritura Modbus desde un equipo fuera del inventario |
| `ot-connection-scan` | media | 3 intentos de conexión en 10 s desde un origen (sondeo) |
| `modbus-write-burst` | media | 5 escrituras en 10 s hacia un mismo equipo |
| `dnp3-restart-or-stop` | alta | Reinicio o parada de aplicación DNP3 |
| `iec104-command-outside-gateway` | alta | Comando IEC 104 desde un origen que no es la pasarela |
| `ot-traffic-with-public-ip` | alta | Tráfico industrial con una IP pública (`any_of` sobre origen y destino) |

### 4.6 Integración

- **Modelo**: `model.detections`; `to_dict` lo emite solo si hay reglas.
- **Informe HTML**: sección de detección con reglas, alertas y hosts, en ES/EN.
- **API**: los resultados incluyen el motor `detection`; `/api/plant` no devuelve `detections` (las alertas viajan en `/api/results`).
- **Frontend**: página "Detección OT" (`pages/Detection.tsx`) con tarjetas de resumen, tabla de reglas con barras SVG y lista de hallazgos; tipos y validación en `types.ts` y `guards.ts`.
- **Demo**: aplica las reglas incluidas a las capturas de línea base e incidente. Resultado: línea base sin alertas; incidente con 4 alertas (escritura desde desconocido, sondeo, función crítica fuera de ingeniería, tráfico con IP pública), que suman 4 hallazgos (7 altos y 4 medios en total).

### 4.7 Seguridad de la etapa

| Riesgo | Control |
|---|---|
| Regla que ejecuta código | Reglas solo datos; sin regex, `eval` ni YAML |
| Regla con rutas hacia archivos ajenos | `safe_join` con `realpath`, sin absolutas ni `..`, tope de tamaño |
| Regla o captura que agota memoria o CPU | Topes de eventos, alertas, grupos, listas y archivo |
| Captura corrupta o hostil | El lector PCAP falla con error claro; fuzzing con capturas corruptas |
| Modelo manipulado con alertas falsas o malformadas | `store.normalize` al cargar |
| Texto de la regla inyectando HTML | El informe escapa todo; el frontend no usa `dangerouslySetInnerHTML` |

### 4.8 Pruebas

`tests/test_detection.py` (35 tests): reglas incluidas, validación (claves desconocidas, tipos, funciones inexistentes), rutas, semántica de motor (umbral, supresión, topes), almacenamiento y motor, y CLI. `tests/fuzz.py` suma una sección que muta archivos de reglas y capturas corruptas. Resultado final: 144 tests OK, `bandit` sin hallazgos, fuzzing sin problemas, 16 de 16 pruebas de reglas.

## 4b. Etapa 5: detección por proceso físico

Detalle de uso en [PROCESO-FISICO.md](PROCESO-FISICO.md). Resumen del código:

- **`process/series.py`**: `load_series` lee un CSV con topes (512 MB, 2.000.000 filas, 500 columnas, 40 millones de celdas), tiempo numérico, ISO o `strptime`, celdas no numéricas como "sin dato" y errores claros (`SeriesError`). Solo guarda las columnas pedidas.
- **`process/invariants.py`**: lenguaje de seis tipos (`range`, `rate`, `flatline`, `relation`, `implies`, `balance`). Validación estricta con sugerencias "¿quisiste decir?". Cada invariante compila un verificador `f(i) -> desvío` sin evaluar texto.
- **`process/run.py`**: `run_invariants` evalúa y agrupa las muestras que violan en episodios (`merge_s`, `min_samples`), con topes (200 por invariante, 5.000 en total). Si hay columna de etiqueta calcula ataques detectados, demora, episodios sin ataque, precisión y cobertura.
- **`process/learn.py`**: propone rango, velocidad, "no congelada" y relaciones lineales desde datos normales; valida lo que genera con su propio parser.
- **`process/store.py`**: valida el bloque `physical` del modelo al cargarlo.
- **`process/synth.py`**: alimentador ficticio con 5 ataques etiquetados para la demo y los tests.
- **`engines/physics.py`**: un hallazgo por invariante violada, ligado al equipo, con `extra` (`kind: "physics"`) para informe, API y frontend.

Resultado en la demo: 5 de 5 ataques detectados con las invariantes escritas a mano, 0 episodios sin ataque, demora media 58 s. Verificación: 175 tests, `bandit` limpio y fuzzing limpio; el fuzzing halló un `TypeError` con un operador de tipo inválido, corregido y cubierto por un test.

## 4c. Etapa 6: cobertura de detección

Detalle en [COBERTURA.md](COBERTURA.md). Resumen del código:

- **`coverage/catalog.py`**: 9 técnicas de MITRE ATT&CK for ICS con peso, tipos de equipo a los que aplican y vía de detección. `kind_of` clasifica el tipo declarado de un equipo; `techniques_in` saca los IDs `T0xxx` de las `refs` de un detector.
- **`coverage/analyze.py`**: `analyze(model, consequence_extra)`. Para cada equipo evaluable calcula técnicas esperadas, cubiertas (por qué detector), sin verificar (regla aplicable pero sin tráfico observado del equipo) y huecos. Una regla cubre un equipo si alguna rama de su alcance (`Rule.scope()`: evento, protocolos y selector de destino) podría dispararse con los flujos conocidos del equipo; para técnicas de perímetro (`T0883`) vale también el tráfico saliente. Las invariantes físicas cubren el equipo que informa la señal. La prioridad combina daño posible (MW simulados, o vínculos del proceso, o un peso por tipo), peso de los huecos y exposición desde un punto de entrada no confiable (reutiliza el alcance del motor de consecuencias).
- **`coverage/suggest.py`**: texto y esqueleto de regla por hueco. Los esqueletos se validan con `parse_rule`; las técnicas de vía física devuelven solo texto (se necesitan datos para aprender invariantes).
- **`engines/coverage.py`**: declara `needs = ("consequence",)`; `run_engines` ejecuta primero la dependencia y se la pasa como `prior`, sin recalcular las simulaciones. Genera hallazgos `low` solo para huecos de prioridad alta; el ranking completo viaja en `extra`.
- **Cambios en etapas anteriores**: `Rule.meta()` ahora incluye `scope`; el importador de arquitectura normaliza los nombres de protocolo como las capturas (`IEC 104` pasa a `iec104`; antes los flujos declarados no coincidían con las reglas); el motor de registro resuelve dependencias entre motores.

Verificación: 197 tests, `bandit` limpio y fuzzing limpio. El fuzzing sobre modelos completos corruptos halló un `TypeError` en mi lectura del bloque de proceso y otro, anterior, en la validación de funciones de la etapa 3; ambos corregidos con test de regresión.

## 4d. Etapa 7: acceso remoto

Detalle en [ACCESO-REMOTO.md](ACCESO-REMOTO.md). Resumen del código:

- **`access/store.py`**: `normalize` valida el bloque `model.remote_access` (política, personas, solicitudes, sesiones, eventos) con topes; un error sale como `AccessError`, que el modelo convierte en `ModelError`.
- **`access/audit.py`**: eventos encadenados por hash (`seq, ts, actor, action, request, session, detail, prev, hash`); `verify` distingue cadena rota y reloj que retrocede.
- **`access/broker.py`**: operaciones del ciclo de vida. Todas reciben `now` de forma explícita. Credencial con `secrets.token_urlsafe(32)`, solo se guarda su SHA-256, `hmac.compare_digest`, un solo uso, bloqueo a los 5 fallos.
- **`access/analyze.py`**: `analyze(model)` revisa todo el historial contra la política y cruza con las alertas de detección y los flujos del modelo. Devuelve problemas y el `extra` (`kind: "access"`), sin hashes de credenciales.
- **`access/demo.py`**: historial ficticio. **`engines/access.py`**: motor `access`.
- **Cambios en etapas anteriores**: `coverage/analyze.py` importa el motor de consecuencias de forma diferida (`_cq()`), lo que resolvió un ciclo de importación; `/api/plant` excluye `remote_access`.

Verificación: 240 tests, `bandit` limpio y fuzzing limpio. Al armar el frontend, la validación de respuestas encontró dos diferencias de formato con el backend (`denial` y `alert_severity`); se corrigieron y quedaron con test.

## 4e. Etapa 7b: marco de acciones

Detalle en [ACCIONES.md](ACCIONES.md). Resumen del código:

- **`actions/store.py`**: `normalize` valida `model.actions` (política con niveles de autonomía por zona, personas, acciones, eventos). `mode` solo admite `lab`. Errores como `ActionError`, que el modelo convierte en `ModelError`.
- **`actions/simulate.py`**: costo de una acción sobre las funciones (`functions.evaluate`) con un escenario de aislamiento o de un solo flujo cortado. Sin funciones el riesgo es `unknown`. `worse` compara dos simulaciones.
- **`actions/manager.py`**: proponer, aprobar, rechazar, ejecutar, revertir, registrar a mano, interruptor general y vencimiento. Al ejecutar vuelve a simular. Reutiliza la auditoría encadenada del broker (`access/audit.py`) y `access.broker.revoke_checked` para `revoke_access`.
- **`actions/analyze.py`**: revisa el historial contra la política y arma las sugerencias a partir de los hallazgos de `segmentation`. **`engines/actions.py`** declara `needs = ("segmentation",)`.
- **`actions/demo.py`**: historial ficticio.
- **Cambios en etapas anteriores**: `access.broker.revoke` se separó en la verificación del aprobador y `revoke_checked`; `/api/plant` excluye `actions`.
- Importaciones diferidas de `runbook` en `actions/simulate.py` para evitar un ciclo (runbook importa los motores).

Verificación: 288 tests, `bandit` limpio y fuzzing limpio (el fuzzer ahora también muta `remote_access` y `actions`). Al armar el frontend, el validador de respuestas volvió a encontrar diferencias de formato con el backend en la etapa 7 (corregidas); en la 7b no apareció ninguna.

## 4f. Etapa 8: incidentes

Detalle en [INCIDENTES.md](INCIDENTES.md). Resumen del código:

- **`incidents/store.py`**: `normalize` valida `model.incidents` (política, personas, casos, eventos; tope de tamaño en cada lista). Errores como `IncidentError`, que el modelo convierte en `ModelError`.
- **`incidents/correlate.py`**: `cluster` agrupa alertas con union-find (un equipo compartido y separación máxima en minutos) en O(n); `build` enriquece cada grupo con técnicas, impacto, sesiones, acciones, señales físicas, hallazgos y próximos pasos.
- **`incidents/manager.py`**: tomar, anotar, cambiar estado, cerrar y reabrir. Valida el id contra el agrupamiento actual y reutiliza la auditoría encadenada del broker.
- **`incidents/analyze.py`**, **`engines/incidents.py`** (`needs` de consecuencia, aislamiento, segmentación, acceso, acciones, cobertura y desvío), **`incidents/report.py`** (ficha en Markdown con el texto escapado) y **`incidents/demo.py`**.
- `/api/plant` excluye `incidents`.
- Al correr la verificación, el fuzzer encontró un fallo previo: una red eléctrica degenerada (impedancia nula) hacía escapar una división por cero de pandapower; ahora se trata como flujo que no converge.

Verificación: 321 tests, `bandit` limpio y fuzzing limpio (el fuzzer ahora también muta `incidents`).

## 4g. Etapa 9: índice de riesgo

Detalle en [RIESGO.md](RIESGO.md). Resumen del código:

- **`risk/store.py`**: `normalize` valida `model.risk` (política con pesos que suman 1, costo, moneda, horas; fotos ordenadas, con tope). Errores como `RiskError`, que el modelo convierte en `ModelError`.
- **`risk/score.py`**: `build` calcula los cinco componentes desde el resultado de los otros motores (`prior`), el piso del eslabón más débil, el costo, las zonas, los equipos y el plan de reducción acumulativo (recalcula el índice saltándose los hallazgos ya resueltos).
- **`risk/manager.py`**: cargar la política y guardar fotos (rechaza un reloj que retrocede). **`risk/report.py`**: informes gerencial y técnico en Markdown con el texto escapado. **`risk/demo.py`**.
- **`engines/risk.py`**: `needs` de los ocho motores que alimentan el índice; solo genera el hallazgo `risk:worsened`.
- `/api/plant` excluye `risk`. El frontend valida cada puntaje en rango 0 a 100.

Verificación: 349 tests, `bandit` limpio y fuzzing limpio (el fuzzer ahora también muta `risk`).

## 5. Cómo extender

- **Regla nueva**: crear `x.rule.json` con una prueba positiva y una negativa, luego `rules validate` y `rules test`.
- **Motor nuevo**: heredar de `Engine`, definir `name`, `title`, `run(model)` y decorar con `@register`.
- **Importador nuevo**: función `importar(ruta, modelo) -> avisos` que use `upsert_*` y lance `ModelError` ante archivos mal formados.

## 6. Límites

Solo análisis pasivo sobre archivos. El flujo de potencia es estacionario. El alcance desde un equipo expuesto asume movimiento lateral sin fricción. Las reglas de la etapa 4 miran protocolo y función; el contenido del proceso lo mira la etapa 5, que todavía no se probó con datasets reales (HAI, BATADAL). No hay autenticación en la API: no se expone fuera del equipo sin un proxy con control de acceso.

## 7. Hoja de ruta

Hechas: 1 a 6. Siguen: 7 broker de acceso remoto, 8 incidentes, 9 índice de riesgo e informes, 10 plataforma (base de datos, usuarios, roles, administración).
