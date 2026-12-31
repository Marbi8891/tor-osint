# Plan de implementación 1.0.0

| Fase | Estado | Resultado |
|---|---|---|
| 1. Auditoría | Hecha | [PROJECT_AUDIT.md](PROJECT_AUDIT.md) |
| 2. Consolidación de ramas | Hecha | `release/1.0.0-rc` contiene `main`, la PR #8 y la PR #9 |
| 3. Arquitectura pasiva | Hecha | [PASSIVE_OSINT.md](PASSIVE_OSINT.md), ADR-001 a 003 |
| 4. Seguridad | Hecha | [SECURITY_AUDIT_1.0.0.md](SECURITY_AUDIT_1.0.0.md) |
| 5. Funcionalidades OSINT | Hecha | Fuentes, historial de IOC, filtros, cronología, exportaciones validadas |
| 6. Interfaz web | Hecha | 20 vistas en claro y oscuro, a 1280 y 390 px |
| 7. CLI y base de datos | Hecha | Esquema 4; migración probada con datos creados por la 0.5 |
| 8. Docker | Hecha | CI con la imagen oficial, incluida la prueba de aislamiento |
| 9. Calidad | Hecha | 438 tests; Python 3.10 a 3.14 en Linux y 3.13 en Windows |
| 10. Documentación | Hecha | README, manual, seguridad, contribución y decisiones |
| 11. Candidata | Preparada | [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) |

## Funcionalidades

| Módulo | Requisito | Estado |
|---|---|---|
| Fuentes | Alta, modificación, eliminación, validación, clasificación, estado, historial | Completo |
| IOC | Normalización, deduplicación, clasificación, relación con fuentes, búsqueda avanzada | Completo |
| Correlación | Página-IOC, grafo, duplicados, historial de coincidencias | Completo |
| Watchlists | Términos e indicadores, alertas, sin duplicados, registro histórico | Completo |
| Análisis temporal | Comparación, cambios de contenido e indicadores, cronología | Completo |
| Exportación | JSON, CSV, STIX 2.1, MISP, HTML | Completo; sin probar en una instancia MISP real |
| Proveedores | crt.sh, Internet Archive, RDAP, GDELT | Implementado; **pendiente de una consulta real** |

## Lo siguiente

1. Revisar las decisiones de [DECISIONS.md](DECISIONS.md), sobre todo ADR-001 y ADR-002.
2. Probar una consulta real por proveedor con un dominio propio.
3. Completar [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) y pasar de `1.0.0rc1` a `1.0.0`.
