# Acceso remoto (etapa 7)

Un tercero que entra por VPN a una subestación es uno de los caminos de ataque más reales en OT. Esta etapa responde: **¿quién entró, a qué equipo, por qué, quién lo autorizó, cuánto duró y pasó algo mientras estaba adentro?**

## Qué es y qué no es

Atalaya hace de **plano de control** del acceso remoto: solicitudes, aprobaciones, políticas, credenciales de un solo uso y registro de auditoría. **No transporta el tráfico de la sesión**: no es un bastión ni un proxy. La sesión real la sigue dando la herramienta que el cliente ya tiene (jump host, VPN, PAM) y Atalaya recibe, por línea de comandos, el inicio y el cierre. Un proxy propio queda para más adelante.

Límites que conviene tener claros desde el principio:

- **La identidad que se declara (`--by`, `--requester`) todavía no se autentica.** Quien tenga acceso al archivo del modelo puede declarar cualquier cuenta. Usuarios, MFA y roles llegan con la etapa 10; hasta entonces las reglas de aprobación se cumplen, pero no se pueden hacer valer frente a alguien que edite el archivo. Por eso el motor vuelve a revisar todo el historial y lo marca si algo no cierra.
- **La cadena de auditoría detecta cambios parciales**, no una reescritura completa del archivo. Conviene anotar el último hash (`access verify`) en otro lugar. La base de datos de la etapa 10 lo endurece.
- Los tiempos los pone quien ejecuta el comando con el reloj de su equipo. No hay opción para falsificar una hora desde la línea de comandos, pero un reloj mal puesto queda registrado y el motor avisa si el tiempo retrocede.

## Ciclo de vida

1. **Solicitud** (`access request`): quién, a qué equipo, por qué método, con qué motivo (mínimo 8 caracteres), desde cuándo y cuántos minutos. Un tercero necesita orden de trabajo.
2. **Aprobación** (`access approve` / `deny`): la aprueba un interno con rol de aprobador, nunca el mismo solicitante, y no dos veces la misma persona. Un equipo **crítico** necesita `critical_approvals` personas distintas (2 por defecto). Es crítico si está en una zona crítica de la política, si su criticidad es alta o si es controlador o pasarela.
3. **Credencial** (`access issue`): se emite solo dentro de la ventana (con una tolerancia). Es un token de 256 bits que se muestra **una vez**; se guarda solo su hash SHA-256.
4. **Inicio** (`access start`): el token se entrega por la variable `ATALAYA_ACCESS_TOKEN` o por `--token-stdin`, nunca como argumento (quedaría en el historial). Sirve una sola vez. Cinco intentos fallidos bloquean la credencial y hay que emitir otra. El mensaje de error es el mismo para todos los motivos, y cada intento fallido queda en la auditoría.
5. **Cierre** (`access close`): con la cantidad de comandos y, si hay, el archivo de grabación; de la grabación solo se guarda el hash SHA-256 y no la ruta.
6. **Revocar** (`access revoke`) corta una sesión abierta y anula la credencial. **`access sweep`** vence las solicitudes cuya ventana pasó; no vence las que tienen una sesión abierta, para que aparezcan como sesión sin cerrar.

Estados de solicitud: pendiente, aprobada, denegada, vencida, revocada, completada. Las sesiones pueden estar abiertas, cerradas o revocadas.

## Política (`policy`)

| Campo | Por defecto |
|---|---|
| `max_minutes` | 240 (1 a 10080) |
| `min_approvals` / `critical_approvals` | 1 / 2 |
| `critical_zones` | ninguna |
| `broker_zone` | sin definir |
| `methods` | ssh, rdp, vnc, https, vpn |
| `grace_minutes` | 10 |
| `require_work_order_third_party` | sí |

## Qué revisa el motor `access`

Vuelve a comprobar todo el historial contra la política, sin confiar en que se usaron los comandos:

| Revisión | Severidad |
|---|---|
| Cadena de auditoría rota | alta |
| Alertas de detección mientras había una sesión en el equipo | alta si alguna es alta, si no media |
| Autoaprobación, aprobador sin rol o externo, aprobaciones insuficientes, requisito bajado en una solicitud crítica | alta |
| Sesión sin solicitud o sin aprobación | alta |
| Solicitante deshabilitado o con cuenta vencida | alta |
| Sesión sin cerrar fuera de su ventana, o fuera de la ventana aprobada | media |
| Tercero sin vencimiento de cuenta, sin orden de trabajo o sin grabación | media |
| Método no permitido, duración excedida, equipo que no está en el modelo | media |
| Sin conducto declarado entre la zona del broker y la del destino | media |
| Reloj que retrocede en la auditoría | media |
| Acceso remoto por fuera del broker (tráfico ssh, rdp, vnc o telnet desde otra zona o IP pública hacia la planta) | media |

La coincidencia con alertas es temporal: dice que ocurrieron al mismo tiempo, no que la sesión las causó.

Referencias: IEC 62443-3-3 SR 1.13 y SR 2.1, MITRE ATT&CK for ICS T0822.

## Configuración (`atalaya.access/1`)

```json
{
  "schema": "atalaya.access/1",
  "policy": {"max_minutes": 120, "critical_approvals": 2, "broker_zone": "DMZ", "methods": ["rdp", "https"]},
  "people": [
    {"id": "m.suarez", "name": "M. Suárez", "kind": "internal", "roles": ["approver", "requester"]},
    {"id": "proveedor.x", "name": "Técnico", "org": "Proveedor X", "kind": "third_party",
     "roles": ["requester"], "expires": 1900000000}
  ]
}
```

Los ids admiten letras, dígitos y `_ . @ -` (hasta 64). Importar reemplaza política y personas, pero no toca las solicitudes ni la auditoría.

## Comandos

```
python -m atalaya access import acceso.json -m planta.json
python -m atalaya access request -m planta.json --requester eng.gomez --target plc-1 --method https --reason "Revisión de lógica" --minutes 60
python -m atalaya access approve AR-0001 --by m.suarez -m planta.json
python -m atalaya access issue AR-0001 -m planta.json            # muestra el token una sola vez
python -m atalaya access start AR-0001 -m planta.json --token-stdin
python -m atalaya access close S-0001 -m planta.json --recording sesion.log --commands 14
python -m atalaya access verify -m planta.json                   # sale con 1 si la cadena está rota
python -m atalaya access list -m planta.json
python -m atalaya access sweep -m planta.json
```

## La demo

`python -m atalaya demo` carga un historial ficticio. En la línea base hay una sesión de un proveedor (con grabación) y otra de ingeniería, ambas en regla y sin hallazgos. En el incidente se suman un tercero con cinco minutos de ventana cuya sesión quedó abierta mientras había una alerta sobre el mismo equipo, una cuenta de tercero sin vencimiento y una solicitud pendiente: tres hallazgos del motor `access`.

## Seguridad del código

- Solo se guarda el hash de las credenciales, y no sale en resultados, API ni informe. `/api/plant` no incluye el bloque `remote_access`.
- Comparación con `hmac.compare_digest`; credencial de un solo uso, con vencimiento y bloqueo.
- Todo el bloque se valida al cargar (tipos, largos, topes, ids) y un error sale como `ModelError`. El fuzzing lo muta.
- Sin ejecución de comandos ni apertura de rutas ajenas: de la grabación solo se lee el archivo indicado, en bloques, para calcular el hash.
