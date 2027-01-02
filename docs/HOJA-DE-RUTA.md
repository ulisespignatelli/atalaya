# Hoja de ruta de Atalaya

Meta: una plataforma de seguridad OT (eléctrica) con un solo modelo de planta y muchos motores encima, comparable en idea a lo que Trend Vision One es para IT. Debe ser lo más funcional posible y dar soluciones reales a clientes.

**Postura:** pasiva por defecto, activa bajo control. Atalaya observa, recomienda y, cuando una persona lo autoriza (o una política de bajo riesgo lo permite), actúa. En OT la disponibilidad va primero: ninguna acción activa se ejecuta sin medir antes su propia consecuencia.

Estado: etapas 1 a 9 hechas (v0.10.0). La 7b solo ejecuta en modo laboratorio.

## Principios de diseño para lo activo

1. **Cuatro niveles de autonomía**, configurables por zona o equipo: observar, recomendar, aprobar y ejecutar, automático (solo acciones de bajo riesgo definidas por el cliente).
2. **Simulación previa:** antes de actuar, el motor de consecuencias calcula el costo de la acción (por ejemplo, MW sin servicio si se aísla una zona).
3. **Aprobación, reversión y auditoría** en toda acción. Doble aprobación en zonas críticas. Límites de frecuencia.
4. **Seguridad de Atalaya primero:** con acciones activas, comprometer Atalaya podría cortar una subestación. Usuarios, MFA, roles y auditoría (etapa 10) van antes de cualquier acción activa.
5. **Probar en laboratorio** (simulador y equipos virtuales) antes de usar en una planta real.
6. **Orquestar lo que el cliente ya tiene** (firewalls, switches, IPS) antes de construir hardware propio.

## Parte A. Etapas del producto

| # | Etapa | Estado |
|---|---|---|
| 1 | Modelo de planta e importadores | Hecha |
| 2 | Consecuencias físicas (flujo de potencia) | Hecha |
| 3 | Aislamiento y recuperación (runbook) | Hecha |
| 4 | Detección como código para OT | Hecha |
| 5 | Detección por física del proceso | Hecha |
| 6 | Cobertura de detección | Hecha |
| 7 | Broker de acceso remoto (plano de control) | Hecha |
| 7b | Marco de acciones (autonomía, simulación previa, aprobación, reversión, auditoría) | Hecha (modo laboratorio) |
| 7c | Primeras acciones de bajo riesgo: aplicar segmentación, ejecutar aislamiento, honeypots | Pendiente |
| 8 | Incidentes (correlación, caso, ficha de evidencia) | Hecha |
| 9 | Índice de riesgo OT e informes ejecutivos | Hecha |
| 10 | Plataforma: base de datos, usuarios, MFA, roles, casos, administración | Siguiente |
| 10b | Vulnerabilidades priorizadas, caminos de ataque y controles compensatorios | Pendiente |

Nota de orden: la 10 es requisito de seguridad para ejecutar acciones reales. Las etapas 7b y 7c pueden diseñarse y probarse en laboratorio antes, pero no usarse en producción hasta tener la 10.

### Etapa 7. Broker de acceso remoto (hecha, v0.7.0)
Hecho: plano de control con solicitudes, doble aprobación en equipos críticos, credenciales de un solo uso, auditoría encadenada y cruce con el modelo y la detección. Falta: bastión o proxy propio que transporte y grabe la sesión, e identidad autenticada (etapa 10). Ver [ACCESO-REMOTO.md](ACCESO-REMOTO.md).
- Solicitudes con motivo, ventana de tiempo y equipo destino; aprobación; políticas por rol y zona.
- Bastión con credenciales de un solo uso, vencimiento obligatorio y grabación de sesiones.
- Acceso centrado en identidad (quién, a qué, cuándo, por qué).
- Cruce con el modelo (¿rompe la segmentación?) y con la detección (¿pasó algo durante la sesión?).
- Se empieza por el plano de control y se integra con un bastión existente; luego un proxy propio.

### Etapa 7b. Marco de acciones (hecha, v0.8.0)
Hecho: tipos `isolate`, `block_flow` y `revoke_access`; niveles de autonomía por zona; simulación previa y nueva medición al ejecutar; doble aprobación en las críticas; reversión; tope por hora; interruptor general; auditoría encadenada; sugerencias a partir de segmentación. Falta: conectores reales (7c) y que las acciones se tengan en cuenta entre sí al simular. Ver [ACCIONES.md](ACCIONES.md).
- Una acción = propuesta, simulación de consecuencia, aprobación, ejecución, verificación, reversión, auditoría.
- Conectores intercambiables (firewalls, switches, NAC).
- Todas las capacidades activas posteriores se enchufan a este marco.

### Etapa 7c. Primeras acciones de bajo riesgo
- **Aplicación de segmentación:** política derivada del tráfico observado y del modelo, enviada a firewalls y switches existentes (Fortinet, Palo Alto, Cisco) con aprobación.
- **Aislamiento automático:** ejecuta el runbook de la etapa 3, con simulación previa y reversión.
- **Honeypots OT:** PLCs señuelo que alertan ante cualquier contacto.

### Etapa 8. Incidentes (hecha, v0.9.0)
Ver [INCIDENTES.md](INCIDENTES.md). Quedó para después: paquete de evidencia con capturas recortadas de antes y después.
- Correlacionar alertas de red, desvíos físicos y huecos de cobertura con línea de tiempo.
- Cadena de ataque (técnicas ATT&CK for ICS), equipos afectados, consecuencia estimada, acciones sugeridas.
- Paquete de evidencia: línea de tiempo y capturas de antes y después.

### Etapa 9. Índice de riesgo e informes ejecutivos (hecha, v0.10.0)
Ver [RIESGO.md](RIESGO.md). Quedó para después: riesgo en seguridad de las personas y consecuencia regulatoria (faltan datos), y calibrar pesos con datos reales.
- Índice explicable: exposición, cobertura, consecuencia, postura, alertas abiertas.
- Riesgo expresado en costo de interrupción, seguridad y consecuencia regulatoria.
- Tendencia por zona y por activo; informe gerencial y técnico.

### Etapa 10. Plataforma
- PostgreSQL, usuarios, MFA, roles finos, auditoría inmutable.
- Gestión de casos, administración, configuración.
- Almacenamiento persistente con historial (pensado para datos que llegan en flujo).

### Etapa 10b. Vulnerabilidades, caminos de ataque, compensación
- **Vulnerabilidades priorizadas "Ahora / Después / Nunca":** equipo, fabricante, modelo y firmware contra avisos ICS-CERT/CISA y KEV (archivo offline), priorizadas por MW en juego, exposición y cobertura.
- **Caminos de ataque explícitos** hasta un objetivo, y "¿y si aplico esta mitigación?".
- **Controles compensatorios** para lo que no se puede parchear: aislar, regla de red, monitoreo; reducen el riesgo calculado. Exportación de reglas a Suricata/Snort.

## Parte B. Capacidades activas y de campo (después de las etapas)

1. **Descubrimiento activo controlado:** consultas de solo lectura a PLCs (identidad, firmware) con límites de ritmo, lista de permitidos y ventanas aprobadas.
2. **Respaldo y restauración de programas de PLC:** copia de lógica y configuración, comparación con línea base, detección de cambios (T0843), restauración.
3. **Parches virtuales:** bloqueo de explotación de vulnerabilidades no parcheables integrando Suricata en modo IPS (integrar antes que construir).
4. **Protección de estaciones (HMI, ingeniería):** lista blanca de aplicaciones y control de USB, con agente propio o integrando Wazuh/osquery.
5. **Playbooks automáticos (SOAR):** flujos que combinan las acciones anteriores.
6. **Ejercicios de mesa generados desde el modelo:** escenarios de ataque con la consecuencia simulada, para entrenamiento.
7. **Asistente de IA** que explique hallazgos; debe funcionar sin internet y sin enviar datos del cliente.

## Parte C. Lo que hace falta para ser profesional

Las tres primeras son las que más separan un proyecto de un producto.

### 11. Validación con datos reales
- Datasets públicos (HAI, BATADAL, capturas ICS) y datos anonimizados de una planta real si se puede formalizar.
- Métricas publicadas: falsos positivos, recall, tiempo de detección, rendimiento.
- Más protocolos: DNP3 con extensiones, IEC 61850 (GOOSE/MMS), Profinet, OPC UA, BACnet.

### 12. Ingesta continua
- Colectores pasivos en puerto espejo (SPAN/TAP), integración con Zeek y Suricata, syslog, historiadores (PI, Ignition).
- Colas, procesamiento incremental, retención de datos.

### 13. Estándares y cumplimiento
- Mapeo a IEC 62443, NIST 800-82, NERC CIP y normativa argentina del sector.
- Informes y evidencia listos para auditoría.

### 14. Integraciones
- SIEM/SOAR (Splunk, Sentinel, QRadar), tickets (Jira, ServiceNow), CMDB.
- Exportación OCSF y STIX/TAXII, inteligencia de amenazas (MITRE, CISA KEV).
- API pública documentada (OpenAPI) y webhooks.

### 15. Escala y confiabilidad
- Multi-tenant, alta disponibilidad, backups, pruebas de carga, observabilidad de la propia plataforma.

### 16. Seguridad del producto
- SSO (SAML/OIDC), gestión de secretos, cifrado en reposo y en tránsito.
- Releases firmados, SBOM, escaneo de dependencias, pentest externo, política de divulgación de vulnerabilidades.

### 17. Operación y soporte
- Despliegue reproducible (Docker/Helm), también en entornos aislados sin internet.
- Actualizaciones de reglas firmadas, guías para administradores y de respuesta a incidentes.

### 18. Lo no técnico
- Piloto real con un cliente, casos de estudio, licencia clara, certificaciones a futuro.

## Lo que se dejó fuera, y por qué
- **Servicio gestionado 24x7 e inteligencia de amenazas propia** (modelo de Dragos): dependen de equipos humanos, no de código. Se cubre integrando feeds públicos.
- **Hardware propio inline:** se evita al principio; se orquesta lo que el cliente ya tiene.

## Límites honestos
- Algunas cosas no las resuelve el código solo: pentest externo, piloto real, certificaciones, datos de una planta real.
- Las capacidades activas exigen laboratorio y, en planta, permiso y ventanas de mantenimiento.
- Vision One es trabajo de cientos de personas durante años. El objetivo realista es una plataforma sólida y bien validada en un nicho (OT eléctrico).
