# Detección por proceso físico

La etapa 4 detecta por el tráfico de red. Esta etapa detecta por **lo que dicen las señales del proceso**: un atacante con credenciales válidas puede mandar órdenes normales, o falsificar la vista del operador (datos falsos, repetición de datos viejos), y ninguna regla de red lo ve. La física no se puede falsificar sin que quede una incoherencia.

## Invariantes

Un archivo `*.inv.json` (`"schema": "atalaya.invariants/1"`) trae una lista de invariantes. Son datos: no hay expresiones ni código.

| Tipo | Campos | Detecta |
|---|---|---|
| `range` | `signal`, `min`, `max` | un valor fuera de lo posible (temperatura, tensión) |
| `rate` | `signal`, `max_per_s` | un salto imposible de la señal |
| `flatline` | `signal`, `window_s`, `eps` | sensor congelado o repetición de datos viejos (replay) |
| `relation` | `y`, `x`, `slope`, `intercept`, `tol` | datos falsos: la potencia no cierra con la corriente, o dos medidores redundantes no coinciden |
| `implies` | `if`, `then` (`signal`, `op`, `value`) | un estado que contradice a otro (corriente con el interruptor "abierto") |
| `balance` | `inputs`, `outputs`, `tol` | lo que entra no es lo que sale |

Campos comunes: `id`, `title`, `severity`, `asset` (el equipo que informa esa señal), `description`, `refs`, `min_samples` (muestras seguidas para contar un episodio, por defecto 2) y `merge_s` (hueco máximo para unir muestras en un mismo episodio, por defecto 5 s). Operadores de `implies`: `gt`, `ge`, `lt`, `le`, `eq`.

Ejemplo (en `atalaya/invariants/feeder.inv.json`):

```json
{"id": "feeder-power-matches-current", "title": "La potencia del medidor A es coherente con la corriente",
 "severity": "high", "asset": "rtu-1", "type": "relation", "y": "feeder_mw_a", "x": "feeder_a",
 "slope": 0.2171, "tol": 1.5}
```

## Comandos

```bash
atalaya physics validate invariantes.json
atalaya physics learn normal.csv -o invariantes.json --time-col time_s --exclude attack --asset rtu-1
atalaya physics detect datos.csv -i invariantes.json -m modelo.json --time-col time_s --label attack
```

- `--time-col`: columna de tiempo (número en segundos o fecha ISO). Con fechas en otro formato, `--time-format` (por ejemplo `%d/%m/%y %H`). Sin columna de tiempo se usa `--step` segundos entre filas.
- `--label`: columna de etiqueta; cualquier valor distinto de 0 se toma como ataque. Verificá cómo codifica la etiqueta tu dataset.
- `detect` guarda el resultado en el modelo; `atalaya run` lo convierte en hallazgos.

## Aprendizaje

`physics learn` propone, por señal, el rango y la velocidad máxima vistos con un margen; un "no congelada" para señales con ruido continuo, y relaciones lineales entre pares de señales con correlación mayor a 0,995. **Es una propuesta, no un veredicto**: revisala y editala antes de usarla. Si los datos "normales" ya contienen un ataque, la invariante lo dará por normal. Las relaciones se buscan solo entre las primeras 40 señales que varían.

## Medición

Con una columna de etiquetas, `detect` informa ataques detectados, tiempo hasta detectar cada uno, episodios sin ataque, y precisión y cobertura por muestra. En la demo: 5 de 5 ataques, 0 episodios sin ataque, precisión 99,9 %, cobertura 84,9 %, demora media 58 s. La demora más grande (230 s) es la subida lenta de temperatura: una invariante de rango tarda en saltar hasta que la señal sale del rango. Eso es un límite honesto de este enfoque.

## Datasets públicos

HAI (turbina de vapor e hidroeléctrica, CSV con ataques etiquetados) y BATADAL (agua, CSV con ataques etiquetados) son datasets públicos en CSV. **Atalaya todavía no se probó con ellos**: la demo usa datos sintéticos propios. Para probarlo: `physics learn` sobre el archivo de operación normal y `physics detect` sobre el de ataques con `--label`. Los nombres de columna se usan tal cual (se quitan espacios en los bordes).

## Límites

Es análisis offline sobre archivos. Son reglas físicas explicables, no machine learning. Los umbrales aprendidos dependen de la calidad de los datos normales y las relaciones lineales no capturan procesos fuertemente no lineales. No distingue una falla real de un ataque: dice que la señal es físicamente incoherente.

## Seguridad

Invariantes solo datos con validación estricta. Los CSV tienen tope de tamaño (512 MB), filas (2.000.000), columnas (500) y celdas totales (40 millones); lo que no es un número finito queda como "sin dato". Errores claros ante tiempo no creciente, columnas repetidas o faltantes, o archivos binarios. Fuzzing con invariantes y series corruptas.
