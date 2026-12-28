# Runbook de contención: Aislar zona DMZ

> Generado por Atalaya a partir del modelo de Distribuidora de ejemplo (ficticia). **No ejecuta ningún cambio.** Revisalo con operaciones antes de usarlo: refleja lo que está declarado en el modelo, que puede estar desactualizado.

## 1. Alcance

- Zonas aisladas: `DMZ`
- Comunicaciones que se cortan: **4**

## 2. Qué cortar

| Flujo | Origen | Destino | Protocolo | Conducto a bloquear |
|---|---|---|---|---|
| `gateway>plc-1:502` | `gateway` | `plc-1` | modbus | `C2` |
| `gateway>subestacion:2404` | `gateway` | `subestacion` | iec 104 | `C7` |
| `h-93-184-216-34>gateway:4840` | `h-93-184-216-34` | `gateway` | opcua | — |
| `hmi>gateway:4840` | `hmi` | `gateway` | opc ua | `C1` |

## 3. Qué pasa con las funciones

| Función | Criticidad | Estado | Motivo |
|---|---|---|---|
| Bombeo de agua | alta | degradada | depende de Telecontrol de la subestación (degradada) |
| Dosificación | alta | degradada | depende de Filtrado (degradada) |
| Telecontrol de la subestación | alta | degradada | flujo gateway&gt;subestacion:2404 cortado |
| Filtrado | media | degradada | depende de Telecontrol de la subestación (degradada) |
| Reportes comerciales | baja | sigue | — |
| Telemetría del tanque | media | sigue | — |

### Operación manual

- **Bombeo de agua**: Arranque y parada desde la botonera local de cada bomba.
- **Dosificación**: Dosificación manual con la planilla de caudales.
- **Telecontrol de la subestación**: Maniobras en la subestación, con personal en sitio.

## 4. Recuperación

Orden sugerido para las funciones afectadas. Los minutos suponen que lo que no depende entre sí se recupera en paralelo.

| Paso | Función | Min propios | Lista al minuto | RTO | ¿Cumple? |
|---|---|---|---|---|---|
| 1 | Telecontrol de la subestación | 25 | 25 | 60 | sí |
| 2 | Bombeo de agua | 30 | 55 | 120 | sí |
| 3 | Filtrado | 40 | 65 | 180 | sí |
| 4 | Dosificación | 20 | 85 | 90 | sí |

## 5. Verificación

1. Confirmar con una captura nueva que los flujos de la sección 2 dejaron de aparecer: `atalaya import capture captura.pcap` y revisar los hallazgos de `drift`.
2. Confirmar con operaciones que las funciones degradadas están en modo manual.
3. Registrar la hora del corte y quién lo autorizó.
