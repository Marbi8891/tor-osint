# Decisiones de arquitectura

Estado «Aceptada (pendiente de revisión)»: implementada en la rama `release/1.0.0-rc`; el propietario la
confirma al aprobar la PR.

## ADR-001 · Retirar el cliente Tor y el crawler

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** el proyecto pasa a ser pasivo. La PR #9 definió una política, pero el crawler seguía
  conectando con los objetivos sin consultarla, y su texto pedía retirarlo o aislarlo.
- **Opciones:** (A) mantenerlo tras una opción; (B) moverlo a un paquete aparte; (C) retirarlo.
- **Decisión:** C. El contenido entra por importación de documentos.
- **Razón:** con A, la garantía dependería de una opción de configuración. B mantiene el código y su
  mantenimiento sin un uso definido.
- **Consecuencias:** quien use `crawl` tiene que capturar por su cuenta. Los datos se migran y el código
  sigue en el historial de Git (commit `3e956e6`). El nombre del proyecto no cambia.

## ADR-002 · Consultas externas desactivadas por defecto

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** hay dos requisitos en tensión: no enviar información de investigaciones a terceros y
  disponer de proveedores con consultas auditables. Toda consulta revela el indicador.
- **Opciones:** (A) sin conectores; (B) conectores activos; (C) conectores desactivados hasta habilitarlos.
- **Decisión:** C. Se habilitan por proveedor al arrancar, nunca desde la web, y solo sale el indicador.
- **Consecuencias:** sin configurar nada, la herramienta trabaja sin red.

## ADR-003 · Cliente HTTPS con la biblioteca estándar

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** `requests` sigue redirecciones, lee proxies y `.netrc` del entorno y resuelve el DNS por su
  cuenta.
- **Decisión:** `http.client` con conexión a la IP ya validada. Se elimina `requests[socks]`.
- **Trade-off:** unas 150 líneas propias, a cambio de dos dependencias menos y de poder fijar la IP.

## ADR-004 · Manifiesto encadenado con ancla externa

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** borrar una entrada del manifiesto pasaba la verificación (H-02 de la auditoría 0.6.0).
- **Opciones:** (A) firma integrada; (B) sellado con un servicio externo; (C) cadena de hashes y ancla manual.
- **Decisión:** C.
- **Razón:** en A la clave estaría en el mismo equipo. B enviaría datos a terceros. C no añade dependencias y
  permite usar GPG o un sello de tiempo externos.
- **Consecuencias:** sin ancla guardada fuera no hay garantía frente a quien controle el equipo.

## ADR-005 · Clave de sesión en la interfaz web

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** cualquier proceso o usuario local podía leer la interfaz y obtener el token CSRF.
- **Decisión:** clave aleatoria por arranque en el enlace, canjeada por una cookie `HttpOnly; SameSite=Strict`.
- **Trade-off:** hay que abrir el enlace completo. La clave queda en el historial del navegador, pero deja de
  servir al cerrar el proceso, salvo que se fije `TOR_OSINT_WEB_TOKEN`.

## ADR-006 · `hatchling` como sistema de construcción

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** con `setuptools`, dos construcciones del mismo commit daban un sdist distinto.
- **Decisión:** `hatchling`, que respeta `SOURCE_DATE_EPOCH`. `make dist-check` lo comprueba.
