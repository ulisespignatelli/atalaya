# Atalaya 🗼

> 🇬🇧 [Short English summary](README.en.md)

**Un modelo de planta único para seguridad OT.** Atalaya junta lo que *declarás* (arquitectura, inventario, reglas de firewall) con lo que *observás* (capturas de red) en un mismo modelo, y sobre ese modelo trabajan todos sus motores. Hoy responde cuatro preguntas: **¿la segmentación respeta las zonas y los conductos?**, **¿lo que pasa en la red coincide con lo que dice el papel?**, **¿qué le pasa al suministro eléctrico si alguien toma el control de un equipo?** y **¿qué sigue funcionando si aíslo una zona, y cuánto tardo en recuperar?**

[![Tests](https://img.shields.io/github/actions/workflow/status/ulisespignatelli/atalaya/tests.yml?label=tests&style=flat-square)](https://github.com/ulisespignatelli/atalaya/actions/workflows/tests.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/ulisespignatelli/atalaya/codeql.yml?label=CodeQL&style=flat-square)](https://github.com/ulisespignatelli/atalaya/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![Núcleo sin dependencias](https://img.shields.io/badge/n%C3%BAcleo-0%20dependencias-success?style=flat-square)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue?style=flat-square)](LICENSE)

![Informe](docs/img/informe.png)

## La idea

Casi toda herramienta OT resuelve una parte: ver tráfico, cruzar CVE, revisar un diseño, simular. Cada una tiene su propio modelo de datos, así que ninguna puede responder preguntas que cruzan partes. Atalaya parte al revés: **primero el modelo, después los motores**.

Con un modelo común, cada motor nuevo se suma a los anteriores en vez de empezar de cero, y aparecen preguntas que ninguna herramienta suelta contesta, por ejemplo:

> *¿Qué caminos hacia equipos de alta consecuencia física no están cubiertos por ninguna detección?*

Esa es la meta del proyecto. La etapa 1 construyó los cimientos, la etapa 2 conecta la red de datos con la red eléctrica, la etapa 3 prepara la contención y la recuperación y la etapa 4 detecta con reglas escritas como código la etapa 5 detecta por la física del proceso y la etapa 6 mide qué daño posible no tiene detección la etapa 7 controla quién entra por acceso remoto y la etapa 7b mide, aprueba y registra las contenciones (en laboratorio).

## Inicio rápido

```bash
git clone https://github.com/ulisespignatelli/atalaya && cd atalaya
python3 -m atalaya demo            # planta ficticia con tráfico sintético
# abrí atalaya-demo/incident/report.html
```

La demo genera una distribuidora ficticia con su arquitectura declarada, su red eléctrica y dos capturas: una **normal** (cero hallazgos) y una con un **incidente** (equipo desconocido que escribe a un PLC y manda un *PLC Stop*, sondeo de puertos y tráfico desde una IP pública). El motor de consecuencias necesita `pandapower` (ver más abajo); sin él, la demo omite esa parte.

Con tus propios datos:

```bash
python3 -m atalaya import architecture arquitectura.json          # zonas, activos, conductos, flujos
python3 -m atalaya import assets activos.csv                      # formato de ot-security-skills
python3 -m atalaya import rules reglas.csv                        # reglas de firewall permitidas
python3 -m atalaya zone OT --name Planta --purdue "Nivel 1" --cidr 10.1.0.0/24
python3 -m atalaya import capture planta.pcap                     # lo observado
python3 -m atalaya import otscope salida-otscope.json             # informe de OTScope
python3 -m atalaya import process proceso.json                    # red eléctrica y qué opera cada equipo
python3 -m atalaya import functions funciones.json                # qué hace la planta y de qué depende

python3 -m atalaya validate                                       # consistencia del modelo
python3 -m atalaya run -o salida/                                 # motores + informe HTML
python3 -m atalaya runbook --outside -o runbook.md                # runbook para aislar IT, terceros y exterior
```

El núcleo requiere Python 3.9+ y nada más. Para el motor de consecuencias: `pip install "atalaya[consequence]"` (instala `pandapower`). `run` sale con código 1 si hay hallazgos de severidad alta (configurable con `--fail-on`).

## Qué hace hoy (etapas 1 a 9)

| Pieza | Detalle |
|---|---|
| **Modelo de planta** | Zonas, activos, conductos y flujos, con la evidencia de cada dato (declarado u observado, y de qué archivo). JSON legible, pensado para git. Ver [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) |
| **Importadores** | Arquitectura de referencia (formato de `der-ot-security`), activos y reglas en CSV (formato de `ot-security-skills`), informe JSON de OTScope, y capturas PCAP/PCAPNG propias de Atalaya |
| **Motor `segmentation`** | Flujos entre zonas sin conducto, accesos de IT o terceros directo a la planta (salto de niveles Purdue), IP públicas en tráfico industrial, activos sin zona |
| **Motor `drift`** | Equipos observados que no están en el inventario, flujos observados que no están declarados, flujos declarados que nunca aparecen |
| **Motor `consequence`** | Simula la pérdida de control de cada equipo sobre la red eléctrica y calcula MW sin servicio, sobrecargas y tensiones fuera de rango. Además, desde cada equipo expuesto (IT o terceros, fuera de inventario, IP pública, sin zona) calcula todo lo que alcanza y simula tomarlo a la vez. Ver abajo |
| **Motor `isolation`** | Simula aislar IT y terceros, cada zona o un equipo sospechoso, y dice qué funciones siguen, quedan degradadas (operación manual) o se pierden. Calcula el orden de recuperación, la ruta crítica y si se llega al RTO de cada función. Ver abajo |
| **Motor `detection`** | Aplica reglas de detección escritas como datos (JSON) a las capturas y agrupa las alertas por regla y origen. Viene con 7 reglas y sus pruebas. Ver abajo |
| **Motor `physics`** | Evalúa invariantes físicas (rango, velocidad de cambio, sensor congelado, relación entre señales, implicación, balance) sobre series de tiempo en CSV, aprende propuestas desde datos normales y mide la detección contra etiquetas. Ver abajo |
| **Motor `coverage`** | Cruza equipos, técnicas de ataque (MITRE ATT&CK for ICS), detectores (reglas de red e invariantes físicas), tráfico observado, daño posible y exposición. Dice dónde falta detección y por dónde conviene empezar. Ver abajo |
| **Motor `incidents`** | Agrupa las alertas en incidentes, arma la cadena de ataque, el impacto posible, las sesiones y acciones relacionadas y los próximos pasos, y lleva el caso (responsable, notas, cierre con rol). Ver [docs/INCIDENTES.md](docs/INCIDENTES.md) |
| **Motor `risk`** | Índice de riesgo OT de 0 a 100 con cinco componentes explicables, pérdida posible en dinero (si se configura el costo por MWh), tendencia con fotos, plan de reducción acumulativo e informes gerencial y técnico. Ver [docs/RIESGO.md](docs/RIESGO.md) |
| **Runbook** | `atalaya runbook` genera en Markdown qué cortar, qué pasa con cada función, operación manual y orden de recuperación. Solo texto: no ejecuta nada |
| **Informe** | HTML autocontenido con CSP estricta, mapa por zonas, tablas de consecuencias y de aislamiento, y hallazgos con su referencia a IEC 62443. Español o inglés |

### Consecuencias: de la red de datos a la red eléctrica

![Consecuencias](docs/img/consecuencias.png)

Los otros motores dicen qué está mal configurado. Este dice **cuánto importa**. Se le explica al modelo cómo es la red eléctrica y qué elemento opera cada equipo:

```json
{
  "kind": "power",
  "grid": {"builtin": "cigre_mv"},
  "bindings": [
    {"asset": "plc-1",       "trips": ["line:L1"]},
    {"asset": "subestacion", "trips": ["trafo:T1"]}
  ]
}
```

- **`grid`**: una red de prueba que trae pandapower (`cigre_mv`, `case9`, `case14`, `example_simple`) o una red propia en JSON (`atalaya.grid/1`: barras, líneas, transformadores y cargas, ver [la demo](atalaya/demo.py)). Atalaya **no abre archivos de pandapower**: su formato JSON puede instanciar clases arbitrarias y una herramienta de seguridad no debe abrir archivos así.
- **`bindings`**: qué elementos abre cada equipo (`line`, `trafo`, `load` o `sgen`, por nombre o por índice).
- **Caso base y peor caso**: cada escenario se compara con la red sana. Las sobrecargas y tensiones que ya existían no se cuentan.
- **Alcance**: desde un equipo expuesto se sigue cada flujo, cada conducto y cada zona hasta 3 saltos (configurable en `assumptions`). Supone movimiento lateral sin fricción, así que es un **techo**, no una predicción.

Severidad: alta si deja sin servicio el 20 % o más de la carga, o si el sistema colapsa; media desde el 5 %, o si hay sobrecargas o tensiones fuera de rango nuevas; baja si hay alguna pérdida.

### Aislamiento y recuperación

![Aislamiento](docs/img/aislamiento.png)

La pregunta que plantea CISA CI Fortify: **¿la planta puede operar si hay que cortarla de IT, de terceros o de internet?** Si no puede, no se la puede aislar cuando más hace falta. Se declara qué hace la planta y de qué depende cada cosa:

```json
[
  {"id": "bombeo", "name": "Bombeo de agua", "criticality": "high",
   "requires": {"assets": ["plc-1"], "flows": ["hmi>plc-1:502"]},
   "manual_fallback": true, "fallback_note": "Botonera local de cada bomba.",
   "depends_on": ["energia"], "rto_minutes": 120, "recovery_minutes": 30}
]
```

- **Escenarios**: aislar IT, terceros y exterior; aislar cada zona; contener cada equipo expuesto. Aislar corta las comunicaciones que cruzan el límite del grupo; los equipos aislados siguen funcionando en local.
- **Estados**: la función *sigue*, queda *degradada* (se perdió lo remoto pero hay operación manual) o se *pierde* (sin respaldo). Una dependencia caída arrastra a quien depende de ella.
- **Recuperación**: orden por dependencias, ruta crítica y comparación con el RTO. Lo que no depende entre sí se supone que se recupera en paralelo.
- **Hallazgos**: una función que se pierde o degrada al aislar IT y terceros, un RTO que no se alcanza, o dependencias circulares.
- **Runbook**: `atalaya runbook --isolate-zone DMZ` o `--outside`, `--isolate-asset`, `--shutdown`.

Probado con los archivos reales de `der-ot-security` (coincide con su validador: mismos 3 flujos sin conducto) y de `ot-security-skills`.

### Detección como código

Las reglas son archivos `*.rule.json` (esquema `atalaya.rule/1`). Son solo datos: sin expresiones regulares, sin código y sin YAML, así que cargar una regla no puede ejecutar nada. Cada regla trae sus propias pruebas contra capturas, con al menos un caso que debe alertar y otro que no.

```json
{
  "schema": "atalaya.rule/1",
  "id": "modbus-write-from-unknown-host",
  "title": "Escritura Modbus desde un equipo que no está en el inventario",
  "severity": "high",
  "match": {"event": "request", "protocol": "modbus", "state_changing": true, "src": {"unknown": true}},
  "tests": [
    {"name": "incidente", "capture": "captures/incident.pcap", "model": "captures/planta.json", "expect": {"alerts": 1}},
    {"name": "tráfico normal", "capture": "captures/benign.pcap", "model": "captures/planta.json", "expect": {"alerts": 0}}
  ]
}
```

```bash
python -m atalaya detect captura.pcap -m modelo.json     # aplica las reglas y guarda las alertas en el modelo
python -m atalaya rules validate [carpeta]                # valida el formato
python -m atalaya rules test [carpeta]                    # corre las pruebas de cada regla contra sus capturas
python -m atalaya run -m modelo.json                      # el motor detection suma los hallazgos
```

Se pueden combinar condiciones de protocolo, función, puerto, origen y destino (por equipo, zona, CIDR, "desconocido" o "IP pública"), usar `any_of`, y sumar un umbral (`count` en `window_s` segundos, agrupado por origen, destino, función o puerto). La guía para escribir reglas está en [docs/REGLAS.md](docs/REGLAS.md).

### Detección por proceso físico

La etapa 4 mira el tráfico. Pero un atacante con credenciales válidas manda órdenes normales por la red, o falsifica lo que ve el operador. Lo que no se puede falsificar es la física: la potencia tiene que ser coherente con la corriente, una temperatura no sube 30 °C en un segundo, un interruptor abierto no tiene corriente. Las invariantes son archivos JSON (`atalaya.invariants/1`), solo datos, sin expresiones ni código.

```bash
python -m atalaya physics learn normal.csv -o invariantes.json --time-col time_s --exclude attack   # propone invariantes (revisalas)
python -m atalaya physics validate invariantes.json
python -m atalaya physics detect datos.csv -i invariantes.json -m modelo.json --time-col time_s --label attack
python -m atalaya run -m modelo.json                                                                 # los episodios se vuelven hallazgos
```

La demo trae un alimentador ficticio con 5 ataques inyectados (datos falsos en un medidor, sensor congelado, interruptor falso, subida lenta de temperatura y salto de corriente). Con las invariantes incluidas se detectan los 5, con 0 episodios sin ataque. Guía en [docs/PROCESO-FISICO.md](docs/PROCESO-FISICO.md).

### Cobertura de detección

Tener reglas no es lo mismo que estar cubierto. `atalaya coverage` responde: **¿qué daño posible no tiene ninguna detección que lo vigile?**

```bash
python -m atalaya coverage -m modelo.json --top 5           # ranking de equipos por prioridad
python -m atalaya coverage -m modelo.json --write-rules sugeridas/   # esqueletos de reglas para los huecos
```

Para cada equipo evalúa las técnicas que le corresponden a su tipo, mira qué reglas o invariantes podrían dispararse con su tráfico o sus señales, y ordena los huecos por daño posible (MW sin servicio si se pierde su control), huecos pesados por técnica y exposición desde un punto de entrada no confiable. Los esqueletos que genera ya pasan `rules validate`, pero hay que agregarles pruebas contra capturas antes de usarlos. Es una **estimación**: una regla cubre un equipo si podría dispararse con el tráfico que el modelo conoce de él, no prueba que vaya a hacerlo en una intrusión real. Guía en [docs/COBERTURA.md](docs/COBERTURA.md).

## API y frontend

Atalaya tiene una API de solo lectura (FastAPI, extra opcional) para que una interfaz web consuma el modelo y los resultados. El frontend vive en otro repositorio, [`atalaya-frontend`](https://github.com/ulisespignatelli/atalaya-frontend), y se levanta por separado.

```bash
pip install -e ".[consequence,api]"
python -m atalaya demo
python -m atalaya serve -m atalaya-demo/incident-model.json   # http://127.0.0.1:8000
```

| Endpoint | Devuelve |
|---|---|
| `GET /api/health` | estado y versión |
| `GET /api/plant` | zonas, equipos, flujos, conductos y funciones del modelo |
| `GET /api/results` | hallazgos de todos los motores, con consecuencias y aislamiento |
| `GET /api/runbook?zone=DMZ` | runbook de un escenario (`zone`, `asset`, `shutdown`, `outside`) |

Escucha solo en 127.0.0.1, valida el encabezado `Host`, tiene CORS cerrado a los orígenes que indiques con `--cors-origin` y no tiene autenticación: no la expongas fuera de tu equipo sin un proxy con control de acceso.

## Cómo se suman los motores

Un motor es una clase que lee el modelo y devuelve hallazgos. Ver la guía en [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md#agregar-un-motor).

```python
@register
class MiMotor(Engine):
    name = "mi-motor"
    title = "Lo que revisa"
    def run(self, model):
        return [Finding("id-estable", "medium", "Título", "Detalle", assets=["plc-1"])]
```

## Hoja de ruta

Cada etapa se puede usar y publicar sola.

- [x] **1. Modelo y entradas:** esquema, importadores, segmentación y deriva
- [x] **2. Consecuencias:** simular la red eléctrica (`pandapower`) y ordenar ataques por daño físico
- [x] **3. Aislamiento y recuperación:** qué sigue funcionando si aíslo una zona, con runbooks
- [x] **4. Reglas como código:** lenguaje de detección OT, con pruebas contra PCAPs
- [x] **5. Detección por proceso:** invariantes físicas aprendidas de series temporales
- [x] **6. Cobertura:** cruzar 2, 4 y 5 para encontrar caminos críticos sin detección
- [x] **7. Acceso remoto:** solicitudes, doble aprobación en equipos críticos, credenciales de un solo uso y auditoría encadenada (plano de control)
- [x] **7b. Marco de acciones:** niveles de autonomía por zona, simulación del costo, aprobación, reversión y auditoría; solo en modo laboratorio
- [x] **8. Incidentes:** alertas agrupadas con cadena ATT&CK, impacto posible, línea de tiempo, próximos pasos y caso con auditoría
- [x] **9. Índice de riesgo e informes ejecutivos:** índice explicable, costo posible, tendencia, plan de reducción, informe para la gerencia

Hoja de ruta completa, incluyendo lo que falta después de la etapa 10: [docs/HOJA-DE-RUTA.md](docs/HOJA-DE-RUTA.md).

## Límites (dichos de entrada)

- Solo análisis de evidencia ya recolectada: no escanea ni envía tráfico.
- Capturas: solo IPv4, sin reensamblado TCP, y se consideran únicamente los protocolos industriales que reconoce. De Modbus, S7comm, DNP3 e IEC 104 se interpretan las órdenes (y cuáles cambian estado); EtherNet/IP y OPC UA solo se identifican, y BACnet se reconoce por puerto. Para disección profunda, usá [OTScope](https://github.com/ulisespignatelli/otscope) e importá su informe.
- El JSON de OTScope solo trae las conversaciones que generaron un hallazgo, así que los flujos que se derivan de él son parciales. Atalaya lo avisa al importar.
- Las zonas y los niveles Purdue inferidos por tipo de equipo son una estimación y quedan marcados como tales.
- Los conductos se comparan por zona de origen, zona de destino y puerto.
- Aislamiento: las funciones, sus dependencias y sus tiempos los declara quien usa la herramienta; Atalaya no los descubre. Un modelo desactualizado da un runbook desactualizado: revisalo con operaciones antes de usarlo. Los tiempos de recuperación en paralelo suponen que hay gente para hacerlo.
- Consecuencias: solo flujo de potencia en régimen permanente (sin dinámica, protecciones ni estabilidad), y solo se modelan los elementos que se declaran. La red eléctrica y su vínculo con los equipos los aporta quien usa la herramienta; la de la demo es ficticia. No incluyas datos de una instalación real sin autorización.

## Desarrollo

```bash
python3 -m unittest discover -s tests -v          # sin pandapower, los tests del motor de consecuencias se omiten
pip install ".[consequence]" && python3 -m unittest discover -s tests -v
python3 tests/fuzz.py 300                          # fuzzing: archivos corruptos contra todos los lectores
pip install bandit && bandit -r atalaya -q         # análisis estático de seguridad
```

## Uso responsable

Herramienta defensiva. Los modelos y capturas de una planta son información sensible: tratalos como confidenciales. Ver [SECURITY.md](SECURITY.md).

## Licencia

MIT
