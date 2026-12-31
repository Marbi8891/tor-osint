# Preparación de la versión 1.0.0

Versión en la rama: `1.0.0rc1`. No se ha creado ninguna etiqueta ni release.

## Criterios de aceptación

| # | Criterio | Estado | Evidencia |
|---|---|---|---|
| 1 | Instalación desde cero | ✅ | Wheel instalado en un entorno vacío; `--version` y `sources` funcionan |
| 2 | CLI | ✅ | `test_cli.py`; flujo con el comando instalado |
| 3 | Aplicación web | ✅ | `test_web.py`; 20 vistas en Chrome sin errores de consola ni peticiones externas |
| 4 | Base de datos consistente | ✅ | Migración real desde 0.5, `db check`, reversión ante fallo |
| 5 | Arquitectura pasiva aplicada y probada | ✅ | `test_architecture.py`, `test_provider_client.py`, `test_passive_policy.py` |
| 6 | Sin rutas que evadan la allowlist | ✅ con límites | No se ha encontrado ninguna; límites en [PASSIVE_OSINT.md](PASSIVE_OSINT.md#límites) |
| 7 | Exportadores validados | ✅ con límites | `stix2`, `stix2-validator` y `pymisp`. Sin instancia MISP real |
| 8 | Custodia reproducible | ✅ | Cadena y ancla, con tests de manipulación |
| 9 | Regresión de seguridad | ✅ | Un test por fallo en [SECURITY_AUDIT_1.0.0.md](SECURITY_AUDIT_1.0.0.md) |
| 10 | Docker con privilegios mínimos | ✅ | CI «Docker aislado» con la imagen oficial: arranque, sesión, sin salida y verificación. En local: UID 1000, sin capacidades, solo lectura |
| 11 | CI en verde | ✅ | PR #11: Python 3.10 a 3.14 en Linux, 3.13 en Windows, paquete, Docker, Tor real y CodeQL |
| 12 | Documentación conforme al código | ✅ | `test_docs.py` comprueba comandos, enlaces y tests citados |
| 13 | Distribución reproducible | ✅ | `make dist-check`: wheel y sdist idénticos en dos construcciones |

## Bloqueos para publicar 1.0.0

- [x] El propietario aprueba ADR-007 (Tor como modo explícito) y ADR-002 (consultas desactivadas por defecto).
- [ ] Una consulta real por proveedor, con un dominio propio:
  `tor-osint --providers crtsh query crtsh tu-dominio.com` (y `rdap`, `internet_archive`, `gdelt`).
- [ ] Revisión de la PR por una segunda persona.

## Pasos de publicación (manuales)

1. Cambiar la versión a `1.0.0` en `pyproject.toml`, `src/tor_osint/__init__.py` y `CITATION.cff`.
2. Renombrar la sección `[1.0.0rc1]` del `CHANGELOG.md` a `[1.0.0]` con la fecha.
3. Fusionar la PR en `main` y cerrar las PR #2, #3, #5, #6, #8, #9 y #10, ya incluidas.
4. Lanzar el workflow **Release**. Crea la etiqueta, la release con `SHA256SUMS` y la imagen Docker.

La candidata `1.0.0rc1` se puede publicar igual y sale como *pre-release*.
