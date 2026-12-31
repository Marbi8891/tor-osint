# Auditoría de seguridad 1.0.0

**Fecha:** 2026-12-31 · **Alcance:** código de `release/1.0.0-rc`, interfaz web, Docker y CI.

Revisión de código con reproducción de los fallos, tests de regresión y recorrido de la interfaz en Chrome.
La ha hecho la misma parte que escribió las correcciones: **no equivale a una auditoría independiente ni a
una prueba de penetración**.

## Vulnerabilidades corregidas

| Id | Severidad | Fallo reproducido | Corrección | Test |
|---|---|---|---|---|
| S-01 | Crítica | El crawler conectaba con los objetivos sin pasar por la política ni por ningún permiso | Tor es un origen que hay que habilitar, limitado a fuentes registradas y bajo la barrera de proceso | `test_only_the_two_clients_import_network_modules`, `test_collect_does_not_use_tor_unless_enabled` |
| S-02 | Crítica | La allowlist aceptaba `https://web.archive.org/save/<objetivo>`, que provoca una visita al objetivo | URL construida por la política | `test_only_the_exact_provider_url_is_allowed` |
| S-03 | Alta | Denegación de servicio: IOC y redacción en tiempo cuadrático (11 s con 40 KB) | Algoritmos lineales | `test_hostile_text_is_analysed_in_linear_time` |
| S-04 | Alta | Exportar a un enlace simbólico sobrescribía el fichero de destino | `os.replace` sobre temporal único | `test_export_replaces_symlink_instead_of_following_it` |
| S-05 | Alta | Borrar una entrada del manifiesto pasaba `verify` | Cadena de hashes y ancla | `test_tampered_manifest_breaks_the_chain`, `test_external_anchor_detects_a_rebuilt_manifest` |
| S-06 | Media | Cualquier usuario local leía la interfaz y obtenía el token CSRF | Sesión con clave | `test_every_route_requires_the_session` |
| S-07 | Media | Una web externa podía generar exportaciones con un GET | POST, `SameSite=Strict`, `Sec-Fetch-Site` | `test_get_never_generates_evidence`, `test_requests_from_other_sites_are_rejected` |
| S-08 | Media | Indicadores `.onion` aceptados para enviarlos a terceros | Rechazo de `.onion`, IPs y nombres internos | `test_private_onion_and_ip_indicators_never_leave` |
| S-09 | Media | Base de datos con permisos `0644` | `0600` al crear y al abrir; `umask 077` | `test_database_file_is_private`, `test_installed_entry_point_activates_the_guard` |
| S-10 | Media | Exportaciones simultáneas: el hash registrado podía no ser el del fichero | Bloqueo entre procesos en escritura y registro | `test_concurrent_exports_match_the_manifest`, `test_manifest_lock_works_between_processes` |
| S-11 | Media | Conexiones HTTP sin tiempo máximo: un cliente detenido retenía un hilo | 30 s | `test_stalled_client_is_disconnected` |
| S-12 | Baja | Token CSRF no ASCII o JSON muy anidado provocaban un error 500 | 403 y 400 | `test_non_ascii_csrf_token_is_a_403`, `test_deeply_nested_json_is_a_400` |
| S-13 | Baja | Puerto fuera de rango lanzaba un error sin controlar en la política | Comparación exacta | `test_only_the_exact_provider_url_is_allowed` |
| S-14 | Baja | El servidor hacía una consulta DNS inversa al arrancar | `server_bind` sin resolución | `test_installed_entry_point_activates_the_guard` y recorrido con la barrera activa |

De la 0.6.0 (PR #8) se conservan H-01 (rutas del manifiesto), H-03 (escrituras simultáneas), H-04 (encuadre
HTTP) y H-05 (regex con tiempo máximo). H-02 (raíz de confianza) queda resuelto con el ancla externa.

## Revisión por categoría

| Categoría | Resultado |
|---|---|
| SSRF | Proveedores: sin URLs del usuario, IP pública validada y fijada, sin redirecciones ni proxies. Tor: solo `.onion` registradas, con proxy local |
| XSS | `textContent` en toda la interfaz, CSP sin `unsafe-inline`; informe escapado y sin scripts. Contenido hostil probado en Chrome sin ejecución |
| CSRF | Token por proceso, `Origin`, `SameSite=Strict`, `Sec-Fetch-Site`, JSON obligatorio |
| Inyección SQL | Parámetros en todas las consultas; solo se interpolan literales fijos y marcadores |
| Path traversal y symlinks | Rutas confinadas al directorio; estáticos en lista blanca; escritura que no sigue enlaces |
| Condiciones de carrera | Bloqueo de fichero en el manifiesto; `BEGIN IMMEDIATE` en la migración |
| Credenciales y secretos en registros | Redacción antes de guardar; la auditoría guarda metadatos. La clave de sesión se imprime a propósito en la terminal, y en Docker queda en `docker compose logs` |
| Validación HTTP | `Host`, tipo exacto, longitud única, sin `Transfer-Encoding`, límites de cuerpo |
| Cabeceras | CSP, `nosniff`, `DENY`, `no-referrer`, COOP, CORP, `no-store`, `Permissions-Policy` |
| Sesiones | Clave y cookie aleatorias por proceso; comparación en tiempo constante |
| Acceso local | Solo loopback, con sesión |
| Permisos | `0600` en POSIX. En Windows dependen de la carpeta |
| Integridad de informes | SHA-256, cadena y ancla. **Sin ancla externa no es independiente de la máquina local** |
| Dependencias | 3 directas, fijadas por hash en Docker |
| Contenedores | UID sin privilegios, sin capacidades, `no-new-privileges`, solo lectura, límites de memoria y procesos |

## Riesgos aceptados

| Riesgo | Motivo |
|---|---|
| El modo Tor contacta con la fuente onion | Decisión del propietario (ADR-007); a petición, una visita por fuente |
| La barrera de proceso no cubre extensiones nativas | Las dependencias no abren conexiones; Docker añade otra capa |
| El servicio `query` de Docker puede llegar a cualquier destino | Docker no filtra por dominio; la aplicación sí |
| `audit_log` editable por quien controle la base | Es un registro de trabajo, no una prueba de autoría |
| Base de datos sin cifrar | Cifrado de disco del sistema |
| Fuerza bruta de la clave web | Clave aleatoria de 192 bits en loopback |
