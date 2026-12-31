# Auditoría del proyecto

**Fecha:** 2026-12-31 · **Referencias:** `main` `e8d8083`, `feature/v0.6.0-hardening` `d52c92e`,
`feature/passive-osint-foundation` `3e956e6`

Los hallazgos marcados con ✔ se reprodujeron ejecutando código antes de corregirlos.

## Línea base

| Rama | Tests | Ruff | CI en GitHub |
|---|---|---|---|
| `main` | 245 en verde | correcto | verde |
| `feature/v0.6.0-hardening` (PR #8) | 257 en verde | correcto | verde |
| `feature/passive-osint-foundation` (PR #9) | 273 en verde | 2 ficheros sin formato | **rojo**, solo por formato |

## Ramas

- La PR #9 parte de la #8 y añade 3 ficheros. No hay conflictos.
- El último commit de la #8 (`d52c92e`) está copiado en la #9 (`b669c8f`): mismo `patch-id`.
- `release/1.0.0-rc` une ambas puntas. El árbol resultante era idéntico al de la #9, así que no se perdió
  ningún cambio.
- Dependabot: las PR #2, #3, #5, #6 y #10 quedan incorporadas en esta rama.

## Matriz

| Componente | Estado inicial | Problema | Prioridad | Acción |
|---|---|---|---|---|
| Arquitectura pasiva | Incompleta | ✔ Ningún módulo usaba la política; el crawler conectaba con los objetivos | Crítica | Tor como modo explícito sobre fuentes registradas (ADR-007); dos clientes, barrera de proceso y test de arquitectura |
| Política de red | Defectuosa | ✔ Aceptaba cualquier ruta del host, incluida `web.archive.org/save/` | Crítica | La política construye la URL y exige igualdad exacta |
| Extracción de IOC y redacción | Funcional | ✔ Coste cuadrático: 11 s con 40 KB | Alta | Análisis por tramos, coste lineal |
| Exportadores | Funcional | ✔ Seguían enlaces simbólicos y sobrescribían ficheros ajenos | Alta | Escritura atómica que sustituye el enlace |
| Cadena de custodia | Parcial | ✔ Borrar una entrada pasaba `verify`; bloqueo solo entre hilos | Alta | Cadena de hashes, ancla externa y bloqueo entre procesos |
| Proveedor RDAP | No viable | `rdap.org` redirige y la política lo prohíbe | Alta | Consulta directa a cada registro según IANA |
| Interfaz web: acceso | Parcial | ✔ Cualquier usuario local obtenía datos y token CSRF | Media | Clave de sesión y cookie estricta |
| Interfaz web: HTTP | Funcional | ✔ GET generaba ficheros; sin tiempo máximo; token no ASCII daba 500 | Media | Exportación por POST, tiempo máximo, 403 |
| SQLite: apertura | Funcional | ✔ Cada conexión escribía; con otro escritor fallaba a los 10 s | Media | Sin escrituras si el esquema está al día |
| SQLite: migración | Parcial | ✔ Una base futura se degradaba; migración no atómica; permisos `0644` | Media | Rechazo, transacción única, copia previa, `0600` |
| Historial de IOC | Incompleto | ✔ `first_seen` se perdía al reaparecer | Media | Tabla `ioc_sightings` |
| Watchlist | Parcial | ✔ Borrar una vigilancia borraba sus alertas | Media | Retirada con historial |
| Fuentes | Incompleta | Solo alta en un fichero de texto; sin edición, baja, estado ni historial | Media | Registro en base de datos |
| STIX 2.1 | Funcional | ✔ Tácticas exportadas como técnicas; identificadores nuevos en cada exportación | Media | Tácticas omitidas, identificadores estables |
| MISP | Sin validar | No se había comprobado con la biblioteca oficial | Media | Test con `pymisp` |
| Docker | Funcional | Servicio Tor heredado; contenedores con salida general; dependencias sin fijar; sin healthcheck en la web | Media | Tor en un perfil aparte con red interna, redes sin salida, hashes, healthcheck |
| CI | Funcional | La prueba de Docker dependía de la red Tor real | Media | Trabajo de Docker sin red externa; el de Tor real, aparte |
| Informe y grafo | Funcional | Una consulta SQL por indicador | Baja | Una consulta por sección |
| Regex del usuario | Funcional | Límite de 50 ms por campo, ajustado para textos de 2 MB | Baja | 2 s por campo y 15 s en total |
| Accesibilidad | Parcial | Sin títulos por vista ni enlace de salto; tablas no accesibles por teclado | Baja | Corregido; axe sin violaciones WCAG A/AA |
| Distribución | Parcial | ✔ sdist no reproducible | Baja | `hatchling` |
| Documentación | Desalineada | Describía el crawler | Media | Reescrita |
| Parser, notas, CVSS, búsqueda FTS5, SimHash | Correctos | — | — | Conservados |

## Deuda técnica

| Tema | Detalle | Prioridad |
|---|---|---|
| Proveedores reales | Conectores probados con respuestas simuladas según la documentación; sin consultas reales | Alta, antes de 1.0.0 |
| `audit_log` sin encadenar | Editable por quien controle la base de datos | Media |
| Python 3.10 | Terminó su soporte oficial en octubre de 2026; se mantiene porque los tests pasan | Media |
| Repetir una exportación sustituye el fichero | Queda el registro, no el contenido anterior | Media |
| Casi duplicados O(n²) | Aceptable hasta miles de páginas | Baja |
| Sin IPv6 ni RDAP para IPs | Documentado | Baja |
| Acciones de GitHub por versión mayor | No fijadas por SHA | Baja |
| Tests del frontend | El recorrido en Chrome es manual; no está en el CI | Baja |
