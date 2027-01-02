# Incidentes (etapa 8)

Agrupa las alertas de detección en **incidentes**, los enriquece con todo lo que Atalaya ya sabe (consecuencia física, acceso remoto, acciones, señales físicas, hallazgos) y lleva el estado de cada caso. Es la pantalla de quien atiende: qué pasó, a quién alcanza, cuánto podría doler y qué hacer ahora.

## Cómo se arma un incidente

Los incidentes **se calculan, no se guardan**. Cada vez que se analiza el modelo, las alertas (`detections.alerts`) se agrupan así:

- Dos alertas van al mismo incidente si comparten un equipo (origen o destino; si no tiene id, su IP) y la separación entre la última alerta del grupo y la siguiente es de `gap_minutes` o menos (30 por defecto).
- El id es `INC-` más 8 caracteres hexadecimales de un hash de la alerta más antigua. Si llegan alertas nuevas al incidente, **el id no cambia**.
- Severidad: la más alta de sus alertas y de los hallazgos que lo tocan.

## Qué se agrega

| Dato | De dónde sale |
|---|---|
| Cadena de ataque | Técnicas ATT&CK for ICS citadas por las reglas, ordenadas por táctica |
| Impacto posible | Escenarios de `consequence` (`entry:<origen>` o `direct:<destino>`). **Es una simulación de lo que alcanza, no un daño comprobado** |
| Sesiones remotas | Sesiones del broker que se solapan con el incidente sobre los equipos afectados |
| Acciones | Acciones de la 7b que tocan esos equipos, con sus eventos en la línea de tiempo |
| Señales físicas | Alertas de `physics` sobre equipos alcanzables. **Se vinculan por equipo, no por hora**: las series físicas no tienen hora absoluta |
| Hallazgos relacionados | Segmentación, desvío, consecuencia, acceso y cobertura que comparten equipos |
| Próximos pasos | Contener, bloquear flujos, cortar sesiones, verificar lecturas, conservar capturas. Los comandos vienen escapados (`<usuario>` se completa a mano) |

## Caso: estados y roles

Lo único que se guarda (`model.incidents`, esquema `atalaya.incidents/1`) es el **caso**: estado, responsable, notas y cierre. Estados: nuevo, en investigación, contenido, cerrado y reabierto (cerrado, pero llegaron alertas después del cierre). Roles: `analyst` y `lead`. Con `close_high_needs_lead` (activo por defecto), cerrar un incidente de severidad alta exige un `lead`. Los hallazgos de un incidente cerrado bajan a `info`.

Cierre con resolución `true_positive`, `false_positive` o `accepted_risk` y un texto de al menos 8 caracteres.

## Comandos

```
python -m atalaya incidents import incidentes.json      # personas y política
python -m atalaya incidents list                         # incidentes y estado
python -m atalaya incidents show INC-xxxxxxxx
python -m atalaya incidents report INC-xxxxxxxx -o ficha.md
python -m atalaya incidents take INC-xxxxxxxx --by j.paz [--assign otro]
python -m atalaya incidents note INC-xxxxxxxx --by j.paz --text "..."
python -m atalaya incidents status INC-xxxxxxxx --by j.paz --state contained
python -m atalaya incidents close INC-xxxxxxxx --by m.suarez --resolution true_positive --text "..."
python -m atalaya incidents reopen INC-xxxxxxxx --by m.suarez --reason "..."
python -m atalaya incidents verify                       # cadena de auditoría
```

## Hallazgos propios

Uno por incidente (`inc:<id>`) y, además: cadena de auditoría rota (`inc:audit-chain`, alta), reloj incoherente (`inc:audit-clock`), cierre sin rol suficiente (`inc:close-role:<id>`, alta), responsable desconocido (`inc:assignee:<id>`), reabiertos (`inc:reopened:<id>`) y casos huérfanos (`inc:orphans`, baja).

## Demo

`python -m atalaya demo` deja dos incidentes en `incident-model.json`: un equipo desconocido que escanea, escribe en tres PLC y toca una sesión de un proveedor (en investigación, asignado a j.paz), y un tráfico con una IP pública hacia la pasarela (nuevo). La línea base no tiene ninguno.

## Límites

- Quien actúa se **declara**, no se autentica, hasta la etapa 10. La cadena de auditoría detecta cambios parciales, no una reescritura completa del archivo.
- Si cambian las reglas o el criterio de agrupación, los ids pueden cambiar y los casos guardados quedan huérfanos (lo avisa `inc:orphans`).
- El impacto es potencial y la vinculación física es por alcance, no por tiempo.
- No se probó con datos reales; la agrupación por equipo compartido es simple a propósito y puede unir de más o de menos.
