# Cobertura de detección

Tener reglas no es lo mismo que estar cubierto. Este análisis responde una pregunta concreta: **de todo el daño posible, ¿qué no tiene ninguna detección que lo vigile?** y ordena los huecos para saber por dónde empezar.

## Cómo funciona

Para cada equipo del inventario de tipo controlador (PLC, RTU, IED), pasarela, HMI o SCADA, o estación de ingeniería:

1. **Técnicas esperadas.** Según su tipo, qué técnicas de ataque le corresponden (catálogo de 9 técnicas de MITRE ATT&CK for ICS).
2. **Detectores que las cubren.** Una regla de red cubre un equipo si podría dispararse con el tráfico que el modelo conoce de ese equipo (protocolo, destino, evento). Una invariante física cubre el equipo que informa la señal. La técnica de cada detector sale de sus `refs` (por ejemplo `T0855`); un detector sin técnica en `refs` no cuenta, y el informe lo avisa.
3. **Visibilidad.** Si no hay tráfico observado del equipo en ninguna captura, una regla de red no lo puede ver: la cobertura queda como "sin verificar" y cuenta como hueco.
4. **Prioridad** (0 a 100) = daño posible × peso de los huecos × exposición.
   - *Daño posible*: MW sin servicio si se pierde el control del equipo o de lo que alcanza (de la simulación con pandapower; sin ella, de los vínculos del proceso; sin proceso, un peso por tipo de equipo).
   - *Peso de los huecos*: cada técnica pesa 1 a 3 (orden no autorizada, descarga de programa y reinicio pesan más que el reconocimiento).
   - *Exposición*: el equipo es alcanzable desde un punto de entrada no confiable (IT o terceros, equipo fuera del inventario, IP pública).

## Técnicas del catálogo

| ID | Técnica | Se cubre con |
|---|---|---|
| T0855 | Orden no autorizada | regla de red |
| T0843 | Descarga de programa | regla de red |
| T0816 | Reinicio o parada del equipo | regla de red |
| T0836 | Modificación de parámetros | regla de red |
| T0846 | Reconocimiento de equipos (T0888 cuenta igual) | regla de red |
| T0883 | Equipo accesible desde internet | regla de red (tráfico entrante o saliente) |
| T0831 | Manipulación del control | invariante física |
| T0856 | Falsificación de lecturas | invariante física |
| T0832 | Manipulación de la vista del operador | invariante física |

## Comandos

```bash
atalaya coverage -m modelo.json                  # ranking completo
atalaya coverage -m modelo.json --top 5          # solo los 5 de mayor prioridad
atalaya coverage -m modelo.json --write-rules sugeridas/
```

`--write-rules` escribe un esqueleto `cover-<equipo>-<tecnica>.rule.json` por cada hueco de red de los equipos mostrados. Los esqueletos pasan `atalaya rules validate`, pero **no traen pruebas**: `atalaya rules test` los rechaza hasta que les agregues una captura que alerte y otra que no. Nunca pisa un archivo que ya existe. Para los huecos de vía física (T0831, T0856, T0832) sugiere aprender invariantes con `atalaya physics learn`.

En el informe HTML y en el frontend aparece como "Cobertura", con un mapa equipos × técnicas y el ranking con las sugerencias. Los huecos de prioridad alta (25 o más) también aparecen como hallazgos de severidad baja (`cov:<equipo>`). Un hueco de cobertura no es un incidente, por eso nunca sube de ahí.

## Cerrar el ciclo

1. `atalaya coverage` muestra que `subestacion` no tiene detección de modificación de parámetros (T0836).
2. `--write-rules` genera `cover-subestacion-t0836.rule.json`.
3. Le agregás pruebas, corrés `atalaya rules test` y `atalaya detect` con tus capturas.
4. `atalaya coverage` otra vez: el hueco desapareció y la prioridad bajó.

## Límites

- Es una **estimación**. Que una regla "podría dispararse" con el tráfico del equipo no prueba que lo haga en una intrusión real: para eso están las pruebas de cada regla.
- Mira lo que el modelo conoce: flujos declarados y observados. Un equipo sin flujos conocidos parece sin cobertura de red.
- El catálogo es corto y simplificado a propósito; no es la matriz completa de ATT&CK.
- Los huecos que dependen de credenciales robadas, accesos físicos o acciones dentro del mismo equipo no se ven desde la red y no se evalúan.
- Los pesos de técnica y de exposición son juicio de ingeniería, no una métrica estándar: sirven para ordenar, no para certificar.

## Seguridad

El análisis solo lee el modelo. El alcance de las reglas guardado en el modelo se valida al cargarlo. Los esqueletos se generan con identificadores saneados, se validan con el mismo parser de reglas antes de escribirse y no se sobrescriben archivos existentes.
