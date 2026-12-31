# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versionado
[SemVer](https://semver.org/lang/es/).

## [1.0.0rc1] - 2026-12-31

Candidata de lanzamiento. Integra el endurecimiento previsto para la 0.6.0 (PR #8) y la base pasiva
(PR #9). Guía: [actualizar desde la 0.5](docs/MANUAL.md#actualizar-desde-la-05).

### Eliminado
- `sources --discovered` y su botón «Añadir»: facilitaban convertir enlaces en destinos. Los enlaces siguen en
  `iocs --type onion`.

### Añadido
- Importación de documentos locales (`import`), con versiones comparables.
- Consultas opcionales a crt.sh, Internet Archive, RDAP y GDELT (`providers`, `query`, `collect`),
  desactivadas por defecto y auditadas.
- Matriz de privacidad de los proveedores ([PROVIDERS.md](docs/PROVIDERS.md)), aviso antes de cada consulta y
  aceptación obligatoria en la web.
- `query --dry-run` y `audit --network`.
- Registro de fuentes: alta, edición, baja, categoría, fiabilidad, estado e historial.
- Historial de coincidencias de cada IOC (`related --history`) y filtros por texto, páginas, fechas,
  fuente y etiqueta.
- Cronología de la investigación (`timeline`).
- Manifiesto encadenado y ancla externa (`anchor`, `verify --anchor`).
- `db check` y `db backup`.
- Interfaz web: gestión de fuentes, importación, cronología, configuración, búsqueda avanzada.
- Validación de STIX con `stix2-validator` y de MISP con `pymisp` en los tests.

### Cambiado
- El `User-Agent` es `tor-osint/<versión>`, sin direcciones ni datos del autor.
- Pausa mínima propia de cada proveedor (13 s en crt.sh).
- **Tor pasa a ser un modo explícito** (ADR-007). `crawl` y `tor-check` se mantienen; en `collect` y en la web
  hay que habilitarlo con `--providers tor`.
- `crawl` visita las fuentes registradas (`sources add tor …`) en lugar de `data/sources.txt`; cárgalas con
  `sources import-list`. Las redirecciones a otro servicio onion se rechazan.
- En Docker, `crawl` tiene su propio servicio, cuya única salida es Tor.
- La interfaz web exige una clave de sesión, incluida en el enlace que imprime `tor-osint web`.
- Las exportaciones desde la web son POST.
- Retirar una vigilancia conserva sus alertas en el historial.
- Los identificadores STIX y MISP son estables entre exportaciones; las tácticas ATT&CK ya no se exportan
  como técnicas.
- Esquema de base de datos 4, con copia previa y migración en una única transacción.
- Imagen Docker con Python 3.13 y dependencias fijadas por hash; `web` y `cli` sin salida a Internet.
- Paquete construido con `hatchling`, reproducible.

### Seguridad
- La allowlist valida la URL completa: antes aceptaba cualquier ruta del host, incluida
  `web.archive.org/save/`, que visita el objetivo.
- Extracción de IOCs y redacción con coste lineal: 40 KB de texto hostil tardaban 11 s.
- Las exportaciones ya no siguen enlaces simbólicos ni pueden cruzarse entre procesos.
- `verify` detecta entradas borradas, editadas o reordenadas en el manifiesto.
- Ficheros privados (`0600`), tiempo máximo por conexión y rechazo de peticiones de otros orígenes.
- Rutas del manifiesto confinadas, encuadre HTTP estricto y regex con tiempo máximo (de la 0.6.0).
- Detalle en [docs/SECURITY_AUDIT_1.0.0.md](docs/SECURITY_AUDIT_1.0.0.md).

### Corregido
- `first_seen` ya no se pierde cuando un IOC desaparece y vuelve.
- Abrir la base de datos ya no necesita el bloqueo de escritura.
- Una base de datos de una versión posterior se rechaza en lugar de degradarse.
- El informe y el grafo hacían una consulta por indicador.

## [0.5.0] - 2026-10-08

### Añadido
- Historial: cada crawl guarda una versión (`snapshots` + `contents` deduplicados); comandos
  `history`, `diff` y `changes`; la salida de `crawl` marca páginas nuevas y con cambios.
- Búsqueda de texto completo con SQLite FTS5 (BM25, prefijos, sin tildes, resaltado);
  `search --substring` mantiene la búsqueda literal.
- Casi duplicados con SimHash (`duplicates --near`), umbral calibrado.
- Watchlist de términos e IOCs con alertas por versión de contenido (`watch`, `alerts`).
- Notas y etiquetas sobre páginas e IOCs (`note`, `tag`).
- IOCs nuevos con validación de checksum: Bitcoin (Base58Check, Bech32/Bech32m), Ethereum
  (EIP-55 con Keccak-256), MITRE ATT&CK y huellas PGP.
- Enriquecimiento CVSS offline desde un JSON de NVD (`nvd-import`).
- Exportación STIX 2.1 y MISP.
- Cadena de custodia: manifiesto SHA-256 de exportaciones e informes, `verify` y `audit`.
- HTML original opcional como evidencia (`crawl --save-raw`, gzip, permisos 0600).
- Interfaz web: cambios y diff, watchlist y alertas, notas y etiquetas, grafo de correlación,
  CVSS, casi duplicados, STIX/MISP, verificación y auditoría.
- Docker Compose con servicio Tor; unidades systemd y ejemplo de cron para crawls programados.
- CI con tests en Python 3.10–3.14 y prueba de extremo a extremo contra la red Tor real
  (Docker + Tor, `tor-check`, crawl de la onion oficial de The Tor Project, informe, STIX y `verify`).
- Análisis de seguridad con CodeQL (Python y JavaScript), workflow de release que publica la
  GitHub Release y las imágenes en GitHub Container Registry, `pre-commit`, `Makefile`,
  código de conducta y `CITATION.cff`.
- Manual: notas de Kali Linux (entorno virtual obligatorio, `web` en otra terminal, `!` en zsh),
  tras probar el flujo completo a mano en Kali rolling con Python 3.14.

### Cambiado
- Esquema de base de datos v3 con migración automática desde v1/v2.
- Frontend dividido en módulos ES.
- `TOR_TIMEOUT` por defecto pasa de 30 a 60 s: en la primera prueba contra la red Tor real, la
  primera conexión a una onion superó los 30 s (descriptor + circuito de rendezvous).

### Corregido
- Indicadores de cabecera ocultos que se mostraban vacíos (`[hidden]` frente a `.pill`).
- Hashes largos que desbordaban la pantalla en móvil.
- Healthcheck del contenedor de Tor: margen de arranque de 5 minutos para el primer bootstrap.

## [0.4.0] - 2026-10-08

### Añadido
- Interfaz web local (`tor-osint web`): panel, fuentes y crawl en segundo plano, páginas,
  búsqueda, IOCs, correlación, duplicados, exportación e informe. Solo loopback, CSRF,
  validación de `Host` y CSP estricta.
- `sources --add`.

## [0.3.0] - 2026-10-08

### Añadido
- Reestructuración del script original en un paquete: configuración, cliente Tor, validación
  de fuentes (checksum onion v3), parser, redacción de secretos, IOCs, SQLite, búsqueda,
  deduplicación, exportación e informe. Tests con pytest y lint con ruff.

### Corregido (respecto al script original)
- XSS en el informe HTML, inyección de fórmulas en CSV, redirecciones fuera de `.onion`,
  respuestas sin cerrar, rate limiting omitido tras errores, comodines `LIKE` sin escapar,
  falsos positivos de IOCs y credenciales guardadas en claro.

[1.0.0rc1]: https://github.com/Marbi8891/tor-osint/compare/e8d8083...release/1.0.0-rc
[0.5.0]: https://github.com/Marbi8891/tor-osint/releases/tag/v0.5.0
[0.4.0]: https://github.com/Marbi8891/tor-osint/commits/v0.5.0
[0.3.0]: https://github.com/Marbi8891/tor-osint/commits/v0.5.0
