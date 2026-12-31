# Seguridad

## Versiones con soporte

| Versión | Soporte |
|---|---|
| 1.0.x (y candidatas) | ✅ |
| < 1.0 | ❌ |

La 0.5 contiene fallos corregidos en la 1.0: ver [auditoría](docs/SECURITY_AUDIT_1.0.0.md).

## Reportar una vulnerabilidad

**No abras un issue público.** Usa el reporte privado de GitHub:
[Security → Report a vulnerability](https://github.com/Marbi8891/tor-osint/security/advisories/new).

Incluye la versión, cómo reproducirlo y el impacto. Intentaré responder en 7 días.

Interesan especialmente:

- cualquier forma de que la herramienta conecte con algo que no sea un proveedor habilitado o una fuente onion
  registrada, o de que lo haga sin habilitarlo;
- fugas de tráfico o DNS fuera de Tor en `crawl`;
- que un indicador `.onion`, una IP o un nombre interno salga del equipo;
- ejecución o renderizado de contenido importado (XSS en la interfaz o en el informe);
- acceso a la interfaz web sin la clave de sesión, CSRF o DNS rebinding;
- credenciales que lleguen a la base de datos, exportaciones o registros;
- manipulaciones del manifiesto que `verify` no detecte y no estén documentadas.

## Modelo de amenazas

| Atacante | Puede | Defensa | Riesgo que queda |
|---|---|---|---|
| Autor del documento importado | Incluir HTML, scripts o texto hostil | Sin ejecución, salida escapada, CSP, análisis de coste lineal, límites de tamaño | Falsos IOCs plantados a propósito |
| Proveedor o red intermedia | Responder datos falsos, redirigir, alterar el DNS | TLS verificado, sin redirecciones, solo IPs públicas, límites y validación | Datos falsos desde un proveedor legítimo |
| Web maliciosa abierta en tu navegador | Enviar peticiones a localhost | Cookie `SameSite=Strict`, CSRF, `Origin`, `Host`, `Sec-Fetch-Site` | — |
| Otro usuario del mismo equipo | Conectar a loopback, leer ficheros | Clave de sesión, permisos `0600` | Un administrador puede leerlo todo |
| Quien controle tu cuenta o equipo | Cambiar base de datos y manifiesto | Cadena de hashes y ancla externa | Sin ancla externa no se detecta |

Fuera del modelo: malware en el equipo, extensiones del navegador y cifrado en reposo.

Los controles de red y sus límites están en [Modelo pasivo](docs/PASSIVE_OSINT.md).

## Uso responsable

Herramienta para investigación autorizada, pasiva por defecto, cumpliendo la legislación aplicable, incluida la de
protección de datos. No incluye ni incluirá autenticación, explotación, evasión de controles ni
envío de formularios. Usa `crawl` solo con fuentes que tengas legitimidad para consultar.
