# Marco de acciones (etapa 7b)

Hasta la etapa 7 Atalaya observaba y recomendaba. Esta etapa le da un **marco para actuar bajo control**: cada contención (aislar una zona, bloquear un flujo, cortar un acceso remoto) se mide antes, pasa por la autonomía que el cliente definió, se aprueba, se ejecuta, se puede revertir y queda en un registro que delata cambios.

## Qué es y qué no es todavía

- **Solo modo laboratorio.** Ejecutar una acción registra el cambio que se haría (los flujos afectados) y marca la acción como ejecutada. **No toca ningún firewall, switch ni equipo.** La política solo admite `mode: "lab"`: un archivo con `production` se rechaza al cargar, y el marco lo vuelve a comprobar al ejecutar.
- Los ejecutores reales (aplicar la segmentación en firewalls existentes, ejecutar el runbook de aislamiento) son la etapa 7c, y no se usarán en producción antes de la etapa 10.
- **Quien actúa se declara, no se autentica** (`--by`), igual que en el broker de acceso remoto. Usuarios, MFA y roles llegan con la etapa 10.
- La auditoría encadenada delata cambios parciales, no una reescritura completa del archivo. Conviene anotar el último hash (`actions verify`).
- Las acciones no se combinan entre sí: cada simulación parte del modelo tal como está, sin sumar lo que otras acciones ya ejecutadas en laboratorio hayan cortado.

## Tipos de acción

| Tipo | Qué hace | Cómo se mide |
|---|---|---|
| `isolate` | Aísla zonas, equipos o "IT, terceros y exterior" | Los flujos que cruzan el límite del grupo aislado se cortan y se evalúan las funciones de la planta (`functions`), con el mismo cálculo del motor de aislamiento |
| `block_flow` | Bloquea un flujo (`origen>destino:puerto`) | Igual, con un solo flujo cortado |
| `revoke_access` | Revoca una solicitud de acceso remoto y corta su sesión | Riesgo bajo. No se revierte: hay que pedir un acceso nuevo |

**Riesgo** (según lo que deja de funcionar): *alto* si se pierde una función de criticidad alta; *medio* si se pierde cualquier función o se degrada una crítica; *bajo* si no. Sin funciones declaradas no se puede medir: queda como **sin medir**, y el marco lo trata como alto. Lo que no se puede medir no se automatiza.

## Niveles de autonomía

Se definen por zona en la política (`autonomy.zones`, con un `default`). Si la acción toca varias zonas gana el más restrictivo.

| Nivel | Qué pasa |
|---|---|
| `observe` | No se admiten propuestas |
| `recommend` | Queda como recomendación. Una persona lo hace a mano y lo registra con `actions done` |
| `approve` | Necesita aprobación y después alguien la ejecuta |
| `automatic` | Se ejecuta sola, **solo si** el riesgo es bajo y la acción no es crítica; si no, queda pendiente como en `approve` |

## Reglas

- **Quién**: propone una persona interna con rol de solicitante; aprueba una persona interna con rol de aprobador, distinta de quien propuso y sin repetirse. Una cuenta vencida no actúa.
- **Críticas**: son las de riesgo alto o sin medir, o las que tocan una zona crítica de la política. Piden `critical_approvals` personas distintas (2 por defecto).
- **Vigencia**: una propuesta vence a los `expire_minutes` (60). No se aprueba ni se ejecuta vencida (`actions sweep` las marca).
- **Volver a medir al ejecutar**: si el costo empeoró desde que aprobaron (más riesgo, una función más perdida, más flujos cortados), no se ejecuta y hay que proponerla de nuevo para que se apruebe con lo actual.
- **Tope por hora** (`max_per_hour`, 3) y **interruptor general** (`actions freeze` / `thaw`, solo aprobadores): con el interruptor activado no se ejecuta nada, tampoco lo automático.
- **Reversión** (`actions rollback`): un aprobador, con motivo. Queda registrada.

## Qué revisa el motor `actions`

Vuelve a comprobar el historial contra la política, sin confiar en que se usaron los comandos:

| Revisión | Severidad |
|---|---|
| Cadena de auditoría rota | alta |
| Autoaprobación, aprobador sin rol o externo, menos aprobaciones de las necesarias, requisito bajado, marcada como no crítica | alta |
| Propuesta de alguien sin rol, ejecutor desconocido, ejecución automática que no correspondía, ejecución en un nivel que solo recomienda, ejecución fuera del modo laboratorio | alta |
| Ejecución después de vencer, más ejecuciones por hora que el tope, reloj que retrocede | media |

Además arma la lista de **acciones sugeridas**: para cada hallazgo de segmentación de severidad alta o media (flujo sin conducto, salto de niveles Purdue, IP pública) propone bloquear el flujo con lo que costaría, de menor a mayor costo. Ver `atalaya actions suggest`.

Referencias: IEC 62443-3-3 SR 2.1 y NIST SP 800-82 Rev. 3 (gestión de cambios en OT).

## Configuración (`atalaya.actions/1`)

```json
{
  "schema": "atalaya.actions/1",
  "policy": {
    "mode": "lab", "min_approvals": 1, "critical_approvals": 2, "critical_zones": ["CTRL"],
    "expire_minutes": 60, "max_per_hour": 3,
    "autonomy": {"default": "approve", "zones": {"EMP": "automatic", "<exterior>": "automatic", "SUBE": "recommend"}}
  },
  "people": [
    {"id": "m.suarez", "name": "M. Suárez", "kind": "internal", "roles": ["approver", "requester"]}
  ]
}
```

`<exterior>` es la zona virtual de "IT, terceros y exterior". Importar reemplaza política y personas, pero no toca las acciones ni la auditoría.

## Comandos

```
python -m atalaya actions import acciones.json -m planta.json
python -m atalaya actions suggest -m planta.json
python -m atalaya actions propose --by eng.gomez --type block_flow --flow "h-10-10-1-99>plc-2:502" --reason "Bloquear el equipo desconocido" -m planta.json
python -m atalaya actions approve AC-0001 --by m.suarez -m planta.json
python -m atalaya actions execute AC-0001 --by m.suarez -m planta.json
python -m atalaya actions rollback AC-0001 --by j.paz --reason "Fin de la prueba" -m planta.json
python -m atalaya actions done AC-0002 --by m.suarez --note "Hecho en el firewall" -m planta.json
python -m atalaya actions freeze --by j.paz --reason "Incidente en curso" -m planta.json
python -m atalaya actions list | verify | sweep -m planta.json
```

`propose --type isolate` acepta `--zone` y `--asset` (repetibles) y `--outside`; `--type revoke_access` usa `--request AR-0001`.

## La demo

`python -m atalaya demo` carga un historial ficticio. La línea base muestra un historial ordenado: una acción crítica con doble aprobación que se ejecuta (laboratorio) y se revierte, una zona en nivel "recomendar" cuyo aislamiento hace una persona a mano, y una acción de riesgo bajo que corre sola. El incidente suma un bloqueo del equipo desconocido y la revocación del acceso del tercero (ambas esperando la segunda aprobación), un aislamiento de la zona de control que se rechaza por su costo y una propuesta que venció. El motor no da hallazgos en la demo: todo se hizo como la política manda.

## Seguridad del código

- Un archivo es entrada no confiable: todo el bloque se valida al cargar (tipos, largos, topes, ids, niveles) y un error sale como `ModelError`. El fuzzing lo muta.
- Nada ejecuta comandos ni abre rutas: el ejecutor de laboratorio solo escribe en el propio modelo.
- `/api/plant` no incluye el bloque `actions`; a los resultados viaja un resumen sin hashes ni parámetros internos.
