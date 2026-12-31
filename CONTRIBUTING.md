# Contribuir

Gracias por el interés. Antes de proponer cambios, ten en cuenta el alcance.

## Alcance (no negociable)

tor-osint es **pasiva por defecto**; Tor es un modo explícito sobre fuentes registradas. No se aceptan cambios que añadan:

- conexiones con objetivos fuera del modo Tor, o con servicios onion no registrados;
- descubrimiento de servicios, crawling recursivo o seguimiento de enlaces;
- autenticación, formularios, fuerza bruta o explotación;
- consultas externas activadas por defecto;
- ejecución o renderizado de contenido importado.

Un proveedor nuevo necesita una justificación en la PR: qué datos ya publicados ofrece y por qué
consultarlo no hace que visite el objetivo.

## Entorno

```bash
python3 -m venv .venv && source .venv/bin/activate
make install
make check
pre-commit install
```

Los tests no usan la red: `conftest.py` hace fallar cualquier conexión externa. Usa siempre datos
ficticios (`example.com`, `203.0.113.0/24`), nunca los de una investigación.

## Reglas de código

- Toda conexión saliente pasa por `provider_client.py` o `tor.py`. `test_architecture.py` lo comprueba.
- Contenido importado = no confiable. En el frontend, nunca `innerHTML`.
- SQL parametrizado; sin consultas dentro de bucles si basta una.
- Los ficheros de salida se escriben con `fsutil.write_atomic`.
- Las regex sobre contenido importado deben tener coste lineal: añade el caso a `test_performance.py`.
- Cada error corregido lleva un test que lo reproduzca.
- Sin dependencias nuevas de ejecución salvo que sean imprescindibles.
- Commits al estilo [Conventional Commits](https://www.conventionalcommits.org/).

Si cambias dependencias, ejecuta `make lock`. Si cambias el esquema, sube `SCHEMA_VERSION` y añade un test
de migración.

## Pull requests

Rellena la plantilla, limita la PR a un cambio y espera al CI en verde. Las decisiones de diseño se
registran en [docs/DECISIONS.md](docs/DECISIONS.md).
