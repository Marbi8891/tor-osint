# Auditoría técnica y plan de hardening — v0.6.0 (histórico)

> Documento histórico. La 0.6.0 no se publicó; sus cambios forman parte de la 1.0. Estado actual en
> [SECURITY_AUDIT_1.0.0.md](SECURITY_AUDIT_1.0.0.md).

**Fecha:** 2026-12-03  
**Rama base:** `main`  
**Commit auditado:** `e8d8083ebc9122ed848ff14d192f84ba3f7bf0eb`  
**Rama de trabajo:** `feature/v0.6.0-hardening`

## Alcance

Revisión estática inicial del cliente Tor, validación de fuentes, crawler, almacenamiento SQLite, cadena de custodia, servidor HTTP local, frontend, Docker y workflows de CI/CD. Esta revisión no equivale a una prueba de penetración ni a una ejecución local de toda la suite.

## Hallazgos confirmados

### H-01 — El verificador de evidencias acepta rutas fuera del directorio de resultados

**Severidad:** Media  
**Componente:** `src/tor_osint/custody.py` — `verify_manifest`

El verificador concatena `manifest_dir` con el valor `file` del manifiesto sin comprobar que la ruta resuelta permanezca dentro de `manifest_dir`. También acepta rutas absolutas. Un manifiesto manipulado puede hacer que `verify` abra y calcule hashes de ficheros ajenos al directorio de evidencias.

**Corrección prevista:** validar el esquema de cada entrada, rechazar rutas absolutas y traversal, resolver la ruta y comprobar que permanece bajo el directorio autorizado. Añadir pruebas para `../`, rutas absolutas y enlaces simbólicos.

### H-02 — El manifiesto no es una raíz de confianza independiente

**Severidad:** Media (limitación de garantía)  
**Componente:** `src/tor_osint/custody.py`

Los hashes de los artefactos se guardan en un JSON editable dentro del mismo directorio. Si un actor puede modificar tanto el artefacto como el manifiesto, puede sustituir ambos y hacer que la verificación posterior pase. El mecanismo detecta cambios respecto al manifiesto disponible, pero no demuestra por sí solo que ese manifiesto sea auténtico o inmutable.

**Corrección prevista:** documentar con precisión esta limitación y diseñar una opción de anclaje externo (por ejemplo, exportación firmada o copia del digest del manifiesto fuera del directorio de evidencias). No presentar el manifiesto local como almacenamiento WORM.

### H-03 — Riesgo de pérdida de entradas por escrituras concurrentes del manifiesto

**Severidad:** Media  
**Componente:** `src/tor_osint/custody.py` — `record_artifact`

La operación leer-modificar-escribir de `manifest.json` no está protegida por un bloqueo. El servidor HTTP usa hilos y puede generar artefactos en peticiones concurrentes; dos operaciones pueden leer la misma versión y una sobrescribir la entrada añadida por la otra.

**Corrección prevista:** serializar la actualización del manifiesto dentro del proceso, escribir un temporal único en el mismo directorio y sustituirlo atómicamente. Añadir una prueba de concurrencia.

### H-04 — Validación incompleta de cabeceras HTTP en POST

**Severidad:** Media-baja  
**Componente:** `src/tor_osint/web.py` — `RequestHandler._read_json`

La comprobación de tipo usa `startswith("application/json")`, por lo que acepta valores como `application/jsonp`. Además, no rechaza longitudes negativas y no valida de forma estricta la sintaxis de la cabecera.

**Corrección prevista:** analizar el media type exacto ignorando parámetros válidos, exigir `Content-Length` decimal no negativo y mantener el límite máximo. Añadir pruebas de cabeceras inválidas.

### H-05 — La búsqueda por expresiones regulares puede consumir CPU de forma desproporcionada

**Severidad:** Media-baja (entrada local, impacto de disponibilidad)  
**Componente:** `src/tor_osint/search.py` — `regex_search`

El motor `re` de la biblioteca estándar no permite fijar un tiempo máximo por búsqueda. Algunos patrones con cuantificadores anidados pueden provocar backtracking exponencial sobre textos almacenados. El patrón lo introduce un usuario local, por lo que no se considera una vía remota de ejecución, pero puede bloquear la búsqueda y degradar el servicio local.

**Corrección prevista:** usar un motor compatible con límites temporales, mantener el límite de longitud del patrón y devolver un error controlado cuando se agote el tiempo.

## Observaciones adicionales

- El cliente Tor desactiva proxies heredados del entorno mediante `trust_env=False`, utiliza `socks5h` y sigue redirecciones manualmente limitadas a destinos onion válidos.
- El crawler no sigue enlaces automáticamente; las fuentes nuevas requieren decisión explícita.
- El tamaño máximo de descarga se aplica al contenido acumulado. El tamaño del último bloque leído puede superar el límite antes de truncarse, acotado por el tamaño del bloque de lectura.
- El servidor valida Host, exige token CSRF en POST, limita el cuerpo a 64 KiB y publica Docker en loopback en el host.
- El workflow CI visible ejecuta pruebas Python 3.10–3.14 y una prueba de integración con Tor real. CodeQL analiza Python y JavaScript.
- La cadena de custodia registra hashes de artefactos y acciones en SQLite, pero la base de datos y el manifiesto locales siguen siendo modificables por quien controle el sistema.

## Estado de implementación en la rama de trabajo

- [x] H-01: se limita la verificación a rutas relativas dentro del directorio autorizado; se rechazan rutas absolutas, traversal y symlinks que resuelvan fuera.
- [x] H-03: actualización del manifiesto serializada dentro del proceso, temporal único y sustitución atómica.
- [x] H-04: media type JSON exacto, rechazo de longitudes negativas/malformadas, longitudes duplicadas y Transfer-Encoding no soportado.
- [x] H-05: motor regex con timeout por campo y error controlado si se supera el límite.
- [x] Pruebas añadidas para traversal, rutas absolutas, symlinks, escrituras concurrentes, cabeceras HTTP inválidas, respuestas Tor malformadas y regex patológicas.
- [x] Cliente Tor: cierre garantizado de la respuesta de comprobación y validación del esquema JSON devuelto.
- [ ] Anclaje externo del manifiesto: pendiente de diseño e implementación.
- [ ] Validación completa de CI y Docker + Tor real en la rama.

## Plan de trabajo restante para v0.6.0

1. Añadir una exportación/verificación del digest del manifiesto para anclaje externo, manteniendo compatibilidad.
2. Revisar la lectura limitada del cuerpo HTTP de Tor y reforzar pruebas de descarga.
3. Diseñar el anclaje externo del manifiesto sin confundirlo con una firma local no confiable.
4. Ejecutar Ruff, pytest, Docker + Tor y CodeQL; revisar el diff antes de solicitar revisión.

## Criterios de aceptación

- Ninguna ruta del manifiesto puede salir del directorio autorizado.
- La verificación rechaza entradas malformadas sin leer rutas arbitrarias.
- Las escrituras concurrentes no pierden entradas.
- POST rechaza media types y longitudes inválidas.
- Los límites de tamaño y redirección del cliente Tor quedan cubiertos por pruebas.
- CI pasa antes de solicitar revisión.
- No se modifica `main` ni se fusiona automáticamente.

## Límites de esta revisión

No se ha ejecutado todavía la suite completa en un entorno clonado ni se han validado manualmente todos los flujos de la interfaz. Los hallazgos se basan en el código de la revisión indicada. Cualquier conclusión adicional deberá confirmarse con pruebas.
