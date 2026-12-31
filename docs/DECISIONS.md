# Decisiones de arquitectura

Estado «Aceptada (pendiente de revisión)»: implementada en la rama `release/1.0.0-rc`; el propietario la
confirma al aprobar la PR.

## ADR-001 · Retirar el cliente Tor y el crawler

- **Fecha:** 2026-12-31 · **Estado:** **Rechazada por el propietario** el 2026-12-31. Sustituida por ADR-007
- **Contexto:** el proyecto pasa a ser pasivo. La PR #9 definió una política, pero el crawler seguía
  conectando con los objetivos sin consultarla, y su texto pedía retirarlo o aislarlo.
- **Opciones:** (A) mantenerlo tras una opción; (B) moverlo a un paquete aparte; (C) retirarlo.
- **Decisión:** C. El contenido entra por importación de documentos.
- **Razón:** con A, la garantía dependería de una opción de configuración. B mantiene el código y su
  mantenimiento sin un uso definido.
- **Consecuencias:** quien use `crawl` tiene que capturar por su cuenta. Los datos se migran y el código
  sigue en el historial de Git (commit `3e956e6`). El nombre del proyecto no cambia.

## ADR-002 · Consultas externas desactivadas por defecto

- **Fecha:** 2026-12-31 · **Estado:** **Aprobada por el propietario** el 2026-12-31
- **Contexto:** hay dos requisitos en tensión: no enviar información de investigaciones a terceros y
  disponer de proveedores con consultas auditables. Toda consulta revela el indicador.
- **Opciones:** (A) sin conectores; (B) conectores activos; (C) conectores desactivados hasta habilitarlos.
- **Decisión:** C. Se habilitan por proveedor al arrancar, nunca desde la web, y solo sale el indicador.
- **Condiciones del propietario:** activación independiente, advertencia de privacidad y registro de actividad
  ([detalle](PROVIDERS.md)).
- **Consecuencias:** sin configurar nada, la herramienta trabaja sin red.

## ADR-003 · Cliente HTTPS con la biblioteca estándar

- **Fecha:** 2026-12-31 · **Estado:** Aceptada (pendiente de revisión)
- **Contexto:** `requests` sigue redirecciones, lee proxies y `.netrc` del entorno y resuelve el DNS por su
  cuenta.
- **Decisión:** `http.client` con conexión a la IP ya validada. Los proveedores no usan `requests`.
- **Trade-off:** unas 150 líneas propias, a cambio de poder fijar la IP.
- **Actualización:** `requests[socks]` se mantiene solo para el cliente Tor (ADR-007).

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

## ADR-007 · Mantener Tor como modo explícito

- **Fecha:** 2026-12-31 · **Estado:** **Aprobada por el propietario** el 2026-12-31
- **Contexto:** el propietario quiere conservar Tor. A la vez, el proyecto pide no contactar con objetivos no
  permitidos y que ningún código eluda la política.
- **Opciones:** (A) restaurar el crawler como estaba; (B) restaurarlo como origen que hay que habilitar;
  (C) usar Tor solo como transporte hacia los proveedores.
- **Decisión:** B. `crawl` y `tor-check` funcionan directamente. En `collect` y en la web, Tor necesita
  `--providers tor`.
- **Razón:** A dejaba el crawler fuera de la política y de la auditoría. C no permite recopilar fuentes onion.
- **Condiciones del propietario:** desactivado por defecto, activación explícita en `collect` y en la web, sin
  conexión directa si Tor falla, y advertencias visibles.
- **Consecuencias:** la herramienta es pasiva **por defecto**, no siempre. Registrar una fuente onion equivale
  a permitirla de forma expresa. Una redirección a otra onion ya no se sigue.
