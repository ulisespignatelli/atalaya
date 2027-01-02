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
- Un archivo es una entrada no confiable. Todo JSON se lee con un lector único que convierte los problemas (JSON inválido, anidado en exceso, no UTF-8) en errores claros. El modelo comprueba los tipos de cada campo al cargarse y al terminar cada importación, y las funciones y el proceso físico se validan antes de que un motor los use. Los puertos, los números de la red eléctrica y las cantidades tienen rango y tope.
- No se deserializa nada con código: no hay `pickle`, `eval`, `exec` ni `subprocess`, y Atalaya **no abre archivos de pandapower** (su JSON puede instanciar clases). La red eléctrica se describe con un formato propio de solo datos.
- El runbook en Markdown escapa todo lo que viene del modelo (nombres, notas, ids) y recorta su largo, para que un nombre de equipo no pueda inyectar Markdown ni HTML. Solo produce texto: no ejecuta ningún cambio.
- Se revisa con `bandit` y con fuzzing (`python tests/fuzz.py`) en el CI. Cada fallo que encontró el fuzzing quedó como prueba de regresión en `tests/test_hardening.py`.
- Las reglas de detección son solo datos JSON: sin regex, sin `eval`, sin código. Se validan de forma estricta (claves desconocidas, funciones que no existen en el protocolo, largos y cantidades con tope). Las pruebas de cada regla leen capturas con `safe_join`: sin rutas absolutas, sin `..`, sin escapes por enlaces simbólicos, con tope de tamaño. El motor limita eventos, alertas por regla, alertas totales y grupos, así que una captura hostil no agota memoria. Las alertas guardadas en el modelo se vuelven a validar al cargar. El fuzzing también muta reglas y capturas corruptas.
- Las invariantes físicas son solo datos JSON (sin `eval`, sin expresiones), con validación estricta de claves, tipos, rangos y largos. Los CSV de series se leen con tope de tamaño, de filas, de columnas y de celdas totales; las celdas que no son números finitos quedan como "sin dato" y un archivo binario o mal codificado produce un error claro. Lo aprendido de datos (`physics learn`) se vuelve a validar antes de escribirse y hay que revisarlo a mano. Los resultados guardados en el modelo se validan al cargar y el fuzzing muta invariantes y series corruptas.
- El análisis de cobertura solo lee el modelo: no abre archivos ni ejecuta nada de lo que contiene. El alcance de las reglas guardado en el modelo se valida al cargar (tipos, largos, listas cortas) y el bloque de proceso se valida antes de usarse. `coverage --write-rules` crea archivos nuevos con nombres que salen de un identificador saneado (solo minúsculas, dígitos y guiones), nunca pisa uno existente y escribe dentro de la carpeta indicada. Los esqueletos se validan con el mismo parser de reglas antes de escribirse.
- El acceso remoto (etapa 7) guarda solo el hash de cada credencial (SHA-256 de un token de 256 bits, de un solo uso, con vencimiento y bloqueo tras 5 fallos) y compara con `hmac.compare_digest`. El token nunca se pasa como argumento (solo `ATALAYA_ACCESS_TOKEN` o `--token-stdin`) y no hay opción para fijar la hora de un evento. Los eventos forman una cadena de hashes que delata cambios parciales, no una reescritura completa. De una grabación solo se guarda el hash, no la ruta. `/api/plant` no incluye este bloque ni los resultados llevan credenciales. Limitación: la identidad declarada en los comandos todavía no se autentica (etapa 10).
- La API (`atalaya serve`, extra opcional `[api]`) es de solo lectura: solo GET, sin escritura ni subida de archivos. Los resultados se calculan una vez al arrancar. Escucha en 127.0.0.1, valida `Host` (contra DNS rebinding), CORS cerrado a orígenes explícitos y sin comodines, sin credenciales, cabeceras de seguridad en cada respuesta, documentación interactiva desactivada por defecto y errores genéricos que no filtran rutas ni trazas. Los parámetros se acotan en cantidad, largo y caracteres. Todavía no tiene autenticación.
