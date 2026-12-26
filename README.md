# Atalaya 🗼

> 🇬🇧 [Short English summary](README.en.md)

**Un modelo de planta único para seguridad OT.** Atalaya junta lo que *declarás* (arquitectura, inventario, reglas de firewall) con lo que *observás* (capturas de red) en un mismo modelo, y sobre ese modelo trabajan todos sus motores. Hoy responde tres preguntas: **¿la segmentación respeta las zonas y los conductos?**, **¿lo que pasa en la red coincide con lo que dice el papel?** y **¿qué le pasa al suministro eléctrico si alguien toma el control de un equipo?**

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

Esa es la meta del proyecto. La etapa 1 construyó los cimientos y la etapa 2 conecta la red de datos con la red eléctrica.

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

python3 -m atalaya validate                                       # consistencia del modelo
python3 -m atalaya run -o salida/                                 # motores + informe HTML
```

El núcleo requiere Python 3.9+ y nada más. Para el motor de consecuencias: `pip install "atalaya[consequence]"` (instala `pandapower`). `run` sale con código 1 si hay hallazgos de severidad alta (configurable con `--fail-on`).

## Qué hace hoy (etapas 1 y 2)

| Pieza | Detalle |
|---|---|
| **Modelo de planta** | Zonas, activos, conductos y flujos, con la evidencia de cada dato (declarado u observado, y de qué archivo). JSON legible, pensado para git. Ver [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) |
| **Importadores** | Arquitectura de referencia (formato de `der-ot-security`), activos y reglas en CSV (formato de `ot-security-skills`), informe JSON de OTScope, y capturas PCAP/PCAPNG propias de Atalaya |
| **Motor `segmentation`** | Flujos entre zonas sin conducto, accesos de IT o terceros directo a la planta (salto de niveles Purdue), IP públicas en tráfico industrial, activos sin zona |
| **Motor `drift`** | Equipos observados que no están en el inventario, flujos observados que no están declarados, flujos declarados que nunca aparecen |
| **Motor `consequence`** | Simula la pérdida de control de cada equipo sobre la red eléctrica y calcula MW sin servicio, sobrecargas y tensiones fuera de rango. Además, desde cada equipo expuesto (IT o terceros, fuera de inventario, IP pública, sin zona) calcula todo lo que alcanza y simula tomarlo a la vez. Ver abajo |
| **Informe** | HTML autocontenido con CSP estricta, mapa por zonas, tabla de consecuencias y hallazgos con su referencia a IEC 62443. Español o inglés |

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

Probado con los archivos reales de `der-ot-security` (coincide con su validador: mismos 3 flujos sin conducto) y de `ot-security-skills`.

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
- [ ] **3. Aislamiento y recuperación:** qué sigue funcionando si aíslo una zona, con runbooks
- [ ] **4. Reglas como código:** lenguaje de detección OT, con pruebas contra PCAPs
- [ ] **5. Detección por proceso:** invariantes físicas aprendidas de series temporales
- [ ] **6. Cobertura:** cruzar 2, 4 y 5 para encontrar caminos críticos sin detección
- [ ] **7. Broker de acceso remoto** con filtrado por protocolo

## Límites (dichos de entrada)

- Solo análisis de evidencia ya recolectada: no escanea ni envía tráfico.
- Capturas: solo IPv4, sin reensamblado TCP, y se consideran únicamente los protocolos industriales que reconoce. De Modbus, S7comm, DNP3 e IEC 104 se interpretan las órdenes (y cuáles cambian estado); EtherNet/IP y OPC UA solo se identifican, y BACnet se reconoce por puerto. Para disección profunda, usá [OTScope](https://github.com/ulisespignatelli/otscope) e importá su informe.
- El JSON de OTScope solo trae las conversaciones que generaron un hallazgo, así que los flujos que se derivan de él son parciales. Atalaya lo avisa al importar.
- Las zonas y los niveles Purdue inferidos por tipo de equipo son una estimación y quedan marcados como tales.
- Los conductos se comparan por zona de origen, zona de destino y puerto.
- Consecuencias: solo flujo de potencia en régimen permanente (sin dinámica, protecciones ni estabilidad), y solo se modelan los elementos que se declaran. La red eléctrica y su vínculo con los equipos los aporta quien usa la herramienta; la de la demo es ficticia. No incluyas datos de una instalación real sin autorización.

## Desarrollo

```bash
python3 -m unittest discover -s tests -v          # sin pandapower, los tests del motor de consecuencias se omiten
pip install ".[consequence]" && python3 -m unittest discover -s tests -v
```

## Uso responsable

Herramienta defensiva. Los modelos y capturas de una planta son información sensible: tratalos como confidenciales. Ver [SECURITY.md](SECURITY.md).

## Licencia

MIT
