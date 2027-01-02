# Índice de riesgo e informes ejecutivos (etapa 9)

Un número de 0 a 100 (más alto es peor) que resume el riesgo OT de la planta, **con la explicación de cada punto**, una pérdida posible en dinero (si se configura), la tendencia en el tiempo y un plan para reducirlo. Lo calcula el motor `risk` a partir de lo que dicen los otros motores; no tiene datos propios salvo la política y las fotos de tendencia.

## Cómo se calcula

Cinco componentes, cada uno de 0 a 100:

| Componente | Peso | Qué mide |
|---|---|---|
| Exposición | 0,25 | Hallazgos de segmentación y desvío. Alta = 10 puntos, media = 4, baja = 1. Se satura: `100 × (1 − e^(−puntos/40))` |
| Consecuencia posible | 0,25 | El peor daño simulado alcanzable desde equipos expuestos (% de carga sin servicio). Si solo hay escenarios directos, cuentan la mitad |
| Cobertura | 0,15 | 100 menos el % de técnicas esperadas que tienen detector |
| Postura y gobierno | 0,15 | Hallazgos del acceso remoto, de las acciones y de la gestión de incidentes (auditoría, cierres, responsables) |
| Alertas abiertas | 0,20 | Incidentes sin cerrar (los nuevos y reabiertos pesan más) y desvíos físicos activos |

Índice = promedio ponderado, pero **nunca menor que 0,7 × el componente más alto** (el eslabón más débil): un punto crítico no se diluye entre componentes buenos. Niveles: bajo < 25, moderado < 50, alto < 75, crítico.

Los pesos, el costo por MWh, la moneda y las horas de restablecimiento se configuran con un archivo `atalaya.risk/1` (ver `risk.json` de la demo).

## Qué muestra

- **Explicación:** valor, peso y puntos de cada componente, y sus principales impulsores (hallazgos concretos).
- **Plan de reducción:** los mayores impulsores en orden, con el índice que quedaría **acumulando** cada paso. Es acumulativo a propósito: si dos caminos llevan al mismo daño, resolver uno solo no baja nada, y el plan lo muestra en vez de ocultarlo.
- **Pérdida posible:** `MW sin servicio del peor caso alcanzable × horas × costo por MWh`. Solo aparece si la política trae el costo. Es una simulación, no una predicción.
- **Por zona y por equipo:** puntaje según los hallazgos que tocan cada uno.
- **Tendencia:** `risk snapshot` guarda una foto del índice. El motor compara con la última y genera un hallazgo (`risk:worsened`, media) si subió 10 puntos o más.

## Comandos

```
python -m atalaya risk import risk.json                  # política
python -m atalaya risk show                              # índice, componentes y plan
python -m atalaya risk snapshot --by ana --label "mensual"
python -m atalaya risk history
python -m atalaya risk report --audience exec -o riesgo-gerencia.md   # una página
python -m atalaya risk report --audience tech -o riesgo-tecnico.md    # con el detalle
```

El informe HTML (`run`) trae la sección "Riesgo OT", y el frontend la página "Índice de riesgo".

## Demo

La línea base da un índice moderado (no tiene hallazgos, pero una falla en la subestación dejaría sin servicio a toda la carga). El modelo con el incidente da un índice alto, con dos fotos previas de la línea base: la tendencia muestra la suba y dispara `risk:worsened`.

## Límites (dichos de entrada)

- El índice **no es una probabilidad ni una medida absoluta**: los pesos y las saturaciones son decisiones de diseño razonadas, no calibradas con datos de incidentes reales. Sirve para priorizar y para comparar la misma planta en el tiempo, no para comparar plantas distintas.
- La consecuencia es una simulación; depende de que el modelo eléctrico y las funciones estén bien cargados.
- El costo solo considera energía no servida por el peor escenario. No incluye seguridad de las personas, multas ni daño a equipos: hoy no hay datos para estimarlos.
- Las fotos no están encadenadas ni firmadas: se pueden editar en el archivo. Muestran evolución, no son prueba.
- Si se resuelven hallazgos y cambia el modelo, el índice cambia: es lo esperado. Pero agregar equipos o reglas también lo mueve, así que una suba no siempre es un empeoramiento real.
- No se probó con datos reales.
