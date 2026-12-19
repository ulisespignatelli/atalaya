# Política de seguridad

Atalaya es una herramienta **defensiva y de solo lectura**: analiza archivos que ya tenés (capturas, inventarios, reglas) y nunca envía tráfico ni escanea ninguna red.

## Uso responsable

- Procesá solo capturas y datos que estés autorizado a manejar.
- Un modelo de planta (activos, zonas, flujos, qué equipo recibe órdenes de quién) y sus capturas son información sensible: describen cómo atacar una instalación. Tratá los archivos `*-model.json`, los PCAP y los informes como confidenciales y no los subas a repositorios públicos.
- La demo (`atalaya demo`) usa una planta **ficticia** y tráfico **sintético**. No contiene datos reales.

## Reportar una vulnerabilidad

Abrí un aviso de seguridad privado en GitHub (pestaña Security > Report a vulnerability) en lugar de un issue público. Entran en el alcance los fallos de análisis que puedan hacer caer la herramienta con entradas mal formadas (PCAP, JSON, CSV).

## Decisiones de diseño

- Sin dependencias de terceros: menor superficie de cadena de suministro.
- Los lectores de PCAP/PCAPNG y de JSON/CSV validan tamaños y estructura; un archivo truncado o mal formado produce un error claro o se omite, nunca se ejecuta.
- El informe HTML es un archivo estático con CSP estricta (`default-src 'none'`), escapa todos los valores y no carga recursos externos.
- Los motores no modifican el modelo.
