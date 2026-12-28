# Escribir reglas de detección

Una regla es un archivo `nombre.rule.json`. Es solo datos: Atalaya nunca ejecuta nada que venga de una regla.

## Campos

| Campo | Obligatorio | Detalle |
|---|---|---|
| `schema` | sí | `"atalaya.rule/1"` |
| `id` | sí | minúsculas, dígitos, `.`, `_`, `-` (hasta 64 caracteres) |
| `title` | sí | texto corto que se muestra en el informe |
| `severity` | sí | `info`, `low`, `medium`, `high` |
| `description` | no | para qué sirve y qué hacer |
| `refs` | no | referencias (MITRE ATT&CK for ICS, IEC 62443) |
| `match` | sí | condición que debe cumplir cada evento |
| `threshold` | no | `{"count": 5, "window_s": 10, "group_by": ["src"]}` |
| `suppress_s` | no | segundos sin repetir la misma alerta (por defecto 60) |
| `tests` | sí para `rules test` | casos contra capturas |

## Eventos

Atalaya analiza dos tipos de evento, siempre del cliente al servidor:

- `request`: un mensaje de un protocolo OT conocido (Modbus, DNP3, IEC 104, S7comm, OPC UA, EtherNet/IP...).
- `connect`: un intento de conexión TCP (SYN sin ACK). Sirve para detectar sondeos.

## Condiciones de `match`

`event`, `protocol`, `function` (nombre de función del protocolo; se valida), `state_changing`, `critical`, `port`, `transport`, `src` y `dst`, y `any_of` (lista de condiciones; alcanza con una).

Los selectores de `src` y `dst`: `asset`, `not_asset`, `zone`, `not_zone`, `unknown` (no está en el inventario declarado), `public` (IP pública), `cidr`, `not_cidr`. Los que consultan el inventario necesitan un modelo (`-m modelo.json`).

## Pruebas

```json
"tests": [
  {"name": "ataque", "capture": "captures/incident.pcap", "model": "captures/planta.json", "expect": {"alerts": 1, "src": "10.10.1.99"}},
  {"name": "normal", "capture": "captures/benign.pcap", "model": "captures/planta.json", "expect": {"alerts": 0}}
]
```

`atalaya rules test` exige al menos un caso positivo y uno negativo por regla. Las rutas son relativas a la carpeta de reglas y no pueden salir de ella.

## Flujo de trabajo

1. Escribí la regla y sumá una captura que la dispare y otra que no.
2. `python -m atalaya rules validate reglas/`
3. `python -m atalaya rules test reglas/`
4. `python -m atalaya detect captura.pcap -m modelo.json -r reglas/`

Las capturas de las reglas incluidas se regeneran con `tools/make_rule_fixtures.py` (datos sintéticos y ficticios).
