# Manual de tor-osint

Referencia de la versión 1.0. Visión general en el [README](../README.md); garantías de red en
[Modelo pasivo](PASSIVE_OSINT.md).

- [Instalación](#instalación)
- [Configuración](#configuración)
- [Conceptos](#conceptos)
- [CLI](#cli)
- [Interfaz web](#interfaz-web)
- [API local](#api-local)
- [Exportación](#exportación)
- [Evidencias](#evidencias)
- [Base de datos y recuperación](#base-de-datos-y-recuperación)
- [Actualizar desde la 0.5](#actualizar-desde-la-05)
- [Arquitectura](#arquitectura)
- [Limitaciones](#limitaciones)

## Instalación

Requisitos: Python 3.10 a 3.14. Dependencias: `beautifulsoup4`, `regex` y `requests[socks]`
(solo para Tor).

**Linux y macOS**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .
tor-osint --version
```

En Kali y Debian el entorno virtual es obligatorio. En zsh, usa comillas simples para textos con `!`.

**Windows**

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install .
```

En Windows los permisos privados de los ficheros dependen de la carpeta: guarda `data` y `results`
dentro de tu perfil de usuario.

**Tor** (solo si vas a usar `crawl`)

```bash
sudo apt install -y tor && sudo systemctl enable --now tor
tor-osint tor-check
```

En Windows o macOS, abre Tor Browser y usa `--socks 127.0.0.1:9150`.

**Docker** (Compose v2)

```bash
mkdir -p data results
docker compose up -d --build
docker compose logs web                               # enlace con la clave de sesión
docker compose run --rm cli import data/captura.html --source 1
docker compose run --rm query query crtsh example.com # consulta a un proveedor

docker compose up -d --build --wait tor               # el primer arranque tarda minutos
docker compose run --rm crawl tor-check
docker compose run --rm crawl crawl
```

Si tu usuario no es el 1000: `TOR_OSINT_UID=$(id -u) TOR_OSINT_GID=$(id -g) docker compose up -d`.
Otro puerto: `TOR_OSINT_PORT=9000`. Los contenedores corren sin root, sin capacidades y con el sistema
de ficheros de solo lectura.

## Configuración

| Variable | Por defecto | Descripción |
|---|---|---|
| `TOR_OSINT_PROVIDERS` | vacío | Orígenes habilitados: `crtsh`, `internet_archive`, `rdap`, `gdelt`, `tor`. Opción: `--providers` |
| `TOR_OSINT_TIMEOUT` | `30` | Segundos por consulta (1-60) |
| `TOR_OSINT_DELAY` | `5` | Segundos mínimos entre consultas de una ejecución (mínimo 1) |
| `TOR_OSINT_MAX_BYTES` | `5242880` | Tamaño máximo de respuesta (máximo 20 MiB) |
| `TOR_OSINT_MAX_QUERIES` | `25` | Consultas máximas por `collect` (máximo 200) |
| `TOR_OSINT_WEB_TOKEN` | aleatoria | Clave de acceso a la web, de 16 caracteres o más |

| Tor | Por defecto | Opción de `crawl` | Descripción |
|---|---|---|---|
| `TOR_SOCKS` | `127.0.0.1:9050` | `--socks` | Proxy SOCKS **local** (Tor Browser usa 9150) |
| `TOR_TIMEOUT` | `60` | `--timeout` | Segundos por petición (1-300) |
| `TOR_DELAY` | `2` | `--delay` | Segundos entre peticiones (mínimo 0,5) |
| `TOR_MAX_BYTES` | `2097152` | `--max-bytes` | Tamaño máximo; lo que exceda se trunca |
| `TOR_MAX_URLS` | `100` | `--max-urls` | Fuentes por ejecución |

Opciones globales, **antes** del comando: `--providers`, `--data-dir`, `--db`, `--results-dir`, `-v`.
Un valor no válido detiene el programa con código 2.

## Conceptos

- **Fuente**: de dónde sale una evidencia. Puede ser una *referencia* (documentos que importas) o una
  *consulta* guardada (proveedor + indicador, o `tor` + URL onion).
- **Página**: un documento o una consulta, identificado por su dirección.
- **Versión**: cada importación o consulta de la misma dirección. Se comparan entre sí.
- **IOC**: indicador extraído y normalizado. Su historial se conserva aunque desaparezca de la página.
- **Fiabilidad**: escala Admiralty, de A (fiable) a E (no fiable); F es «sin valorar».

## CLI

Cada comando tiene `--help`. Códigos de salida: `0` correcto, `1` error de ejecución o verificación
fallida, `2` entrada no válida.

### Fuentes y recopilación

```bash
tor-osint sources                                    # lista (--status active|paused|retired)
tor-osint sources add reference "Foro X" --category foro --reliability C
tor-osint sources add crtsh example.com              # guarda la consulta, no la envía
tor-osint sources edit 1 --status paused --name "Foro X (2026)"
tor-osint sources history 1
tor-osint sources rm 1                               # sus páginas se conservan
tor-osint import a.html b.txt --source 1
tor-osint import a.html --source 1 --url https://foro.example/42 --save-raw
tor-osint providers                                  # catálogo y estado
tor-osint query crtsh example.com --dry-run          # muestra la petición sin enviarla
tor-osint --providers crtsh query crtsh example.com  # guarda la fuente y consulta
tor-osint --providers crtsh,rdap collect             # una consulta por fuente activa
```

**Fuentes onion por Tor**

```bash
tor-osint sources add tor http://<id-v3>.onion/      # valida el checksum v3; no visita
tor-osint tor-check                                  # --show-ip muestra la IP de salida
tor-osint crawl                                      # todas las fuentes Tor activas
tor-osint crawl --url http://<id-v3>.onion/ --timeout 120
tor-osint --providers crtsh,tor collect              # proveedores y Tor en una ejecución
```

`crawl` contacta con el servicio. Los enlaces onion que encuentre aparecen en `tor-osint iocs --type onion`:
decide tú si registrarlos.

`import` admite `.html`, `.htm`, `.xhtml`, `.txt`, `.md`, `.log`, `.csv` y `.json`, hasta 20 MiB. No
ejecuta nada y no abre la dirección de `--url`. `--save-raw` guarda además el original **sin redactar**
en `data/raw/`; el SHA-256 del original se registra siempre.

### Búsqueda y correlación

```bash
tor-osint search "empresa acme"                      # texto completo, prefijos, sin tildes
tor-osint search --substring "100%"
tor-osint regex "CVE-202[0-9]-[0-9]+"
tor-osint iocs                                       # recuento por tipo
tor-osint iocs --type domain --match acme --min-pages 2 --since 2026-01-01 --source 1 --tag phishing
tor-osint related CVE-2024-3400                      # páginas donde aparece ahora
tor-osint related CVE-2024-3400 --history            # todas las veces que se vio
tor-osint duplicates                                 # contenido idéntico (--near: parecido)
```

### Cambios y cronología

```bash
tor-osint changes
tor-osint history 3
tor-osint diff 3                                     # dos últimas versiones (--from 4 --to 9)
tor-osint timeline --kind alert                      # version, alert, note, tag o action
```

### Watchlist, notas y etiquetas

```bash
tor-osint watch add term "acme" --label cliente
tor-osint watch add ioc CVE-2024-3400
tor-osint watch list
tor-osint watch rm 1                                 # sus alertas quedan en el historial
tor-osint alerts                                     # --all, --ack [ID ...]
tor-osint note add page 3 "Mismo kit que el caso anterior"
tor-osint tag add ioc example.com phishing
```

Se crea una alerta por vigilancia, página y versión del contenido: si nada cambia, no se repite.

### CVSS sin conexión

`tor-osint nvd-import nvd.json` lee un fichero de la API 2.0 de NVD que descargas tú.

## Interfaz web

`tor-osint web` imprime un enlace con la clave de la sesión. Sin ese enlace, la interfaz responde 401:
escuchar en loopback no protege de otros usuarios del mismo equipo.

Secciones: panel, fuentes (alta, edición, importación y consultas), cambios, cronología, páginas, buscar,
IOCs, grafo (con vista de tabla), watchlist, duplicados, exportación con verificación y auditoría, y
configuración. Los datos salen siempre de la base de datos local.

Antes de cada consulta, la web muestra qué se envía y a quién, y hay que aceptarlo.
La web no puede habilitar proveedores ni Tor: se hace al arrancar (`tor-osint --providers crtsh,tor web`).
Desde la web se importan documentos de hasta 10 MB.

## API local

La usa la propia interfaz; no es una API pública y puede cambiar entre versiones. Exige la cookie de
sesión; las peticiones POST, además, `Content-Type: application/json` y la cabecera `X-CSRF-Token`.

| Método | Rutas |
|---|---|
| GET | `/api/summary`, `sources`, `sources/{id}/history`, `settings`, `pages`, `pages/{id}`, `pages/{id}/history`, `search`, `regex`, `iocs`, `related`, `duplicates`, `near-duplicates`, `changes`, `diff`, `timeline`, `watchlist`, `alerts`, `annotations`, `tags`, `graph`, `audit`, `collect` |
| POST | `/api/sources`, `sources/update`, `sources/delete`, `import`, `collect`, `export`, `report`, `verify`, `watch`, `watch/delete`, `watch/scan`, `alerts/ack`, `notes`, `notes/delete`, `tags`, `tags/delete` |

## Exportación

```bash
tor-osint export --format json      # páginas e IOCs completos
tor-osint export --format csv       # results.csv y results_iocs.csv
tor-osint export --format stix      # STIX 2.1
tor-osint export --format misp      # evento MISP
tor-osint report --output results/caso-01.html
```

| Formato | Detalles |
|---|---|
| STIX 2.1 | Indicadores, vulnerabilidades y técnicas ATT&CK. Los identificadores son estables entre exportaciones. Se omiten Bitcoin, Ethereum, huellas PGP y tácticas `TA…`: no tienen objeto núcleo |
| MISP | Un atributo por IOC. Distribución «solo tu organización», sin publicar y con `tlp:amber`: revísalo antes de compartir |
| CSV | Las celdas que empiezan por `= + - @` llevan `'` delante para evitar fórmulas |
| HTML | Autocontenido, sin scripts ni enlaces activos |

Los tests validan STIX con `stix2` y `stix2-validator` (OASIS) y MISP con `pymisp`. No se ha probado la
importación en una instancia MISP o un servidor TAXII reales.

Repetir una exportación con el mismo nombre sustituye el fichero. Para conservar cada entrega, usa
`--output` con un nombre distinto.

## Evidencias

Cada exportación e informe se registra en `results/manifest.json` con su SHA-256, fecha y usuario. Cada
entrada incluye además el hash de la anterior.

| Situación | ¿Se detecta? |
|---|---|
| Un fichero cambia o desaparece | Sí, con `verify` |
| Alguien edita, borra o reordena entradas intermedias | Sí, con `verify` (cadena rota) |
| Alguien borra las últimas entradas | Solo con un ancla |
| Alguien rehace el manifiesto completo | Solo con un ancla |

**Ancla externa**

```bash
tor-osint anchor                    # imprime la cabeza de la cadena
tor-osint verify --anchor <sha256>
```

Guarda ese valor **fuera del equipo**: un correo a otra persona, un acta o un sello de tiempo. Un ancla
antigua sigue siendo válida aunque añadas evidencias después.

**Integridad no es autenticidad.** El hash demuestra que algo no ha cambiado, no quién lo hizo. Para la
autoría, firma el manifiesto con una herramienta externa:

```bash
gpg --armor --detach-sign results/manifest.json
gpg --verify results/manifest.json.asc results/manifest.json
```

`tor-osint audit` muestra las acciones realizadas; con `--network`, solo las consultas externas y Tor. Ese registro está en SQLite y no está encadenado.

## Base de datos y recuperación

SQLite en `data/results.db`, esquema 4. Los ficheros se crean con permisos `0600`.

| Tablas | Contenido |
|---|---|
| `sources` | Registro de fuentes |
| `pages`, `snapshots`, `contents` | Estado actual, versiones y textos sin duplicar |
| `iocs`, `ioc_sightings` | Indicadores actuales e historial de coincidencias |
| `watchlist`, `alerts`, `notes`, `tags` | Trabajo del investigador |
| `cve_info`, `audit_log`, `pages_fts` | CVSS, auditoría e índice de texto |

```bash
tor-osint db check                       # integridad del fichero y claves foráneas
tor-osint db backup copias/2026-12.db    # consistente, también con la web en marcha
```

**Restaurar una copia**

1. Para la web y cualquier comando en curso.
2. Aparta la base dañada: `mv data/results.db data/results.db.roto`. Aparta también
   `data/results.db-journal` si existe.
3. Copia la buena: `cp copias/2026-12.db data/results.db`.
4. Comprueba: `tor-osint db check`.

**Migración interrumpida**: se ejecuta en una transacción. Si falla, la base queda como estaba y el
siguiente arranque la repite. Antes de migrar se crea `data/results.db.v<n>.bak`.

**Cadena del manifiesto rota**: no se añaden más entradas. Conserva `manifest.json` como prueba, muévelo
a otro nombre y vuelve a exportar.

## Actualizar desde la 0.5

1. Haz una copia de `data/` y `results/`.
2. Instala la versión nueva y ejecuta `tor-osint sources`. La base se migra sola y tus fuentes onion
   quedan registradas **en pausa**. Reactívalas con `tor-osint sources edit ID --status active`.
3. Si tenías URLs en `data/sources.txt` sin recopilar: `tor-osint sources import-list data/sources.txt`.

| 0.5 | 1.0 |
|---|---|
| `crawl`, `crawl --url`, `tor-check`, `--socks`, `TOR_*` | Igual. `crawl` usa las fuentes registradas, no `sources.txt` |
| Redirecciones a otra onion | Rechazadas: registra el destino si procede |
| Crawl desde la web | Arranca con `--providers tor` |
| `sources --add` | `sources add tor …` |
| `sources --discovered` | `iocs --type onion` (solo como dato) |
| `docker compose run --rm cli crawl` | `docker compose run --rm crawl crawl` |

Una base migrada a la 1.0 no se puede abrir con la 0.5: usa la copia `.v3.bak`.

## Arquitectura

```mermaid
flowchart LR
    F[Documento importado] --> C[collect]
    T[Fuente onion registrada] --> O[tor<br/>solo a petición] --> C
    P[Proveedor registrado] --> K[provider_client]
    Y[passive_policy<br/>construye la URL] --> K
    K --> N[connectors<br/>texto estable] --> C
    C --> R[parser · redact] --> I[ioc · dedup] --> D[(SQLite)]
    D --> W[CLI y web local]
    D --> E[export · interop · report] --> M[custody<br/>manifiesto encadenado]
```

| Módulo | Responsabilidad |
|---|---|
| `passive_policy.py`, `provider_client.py`, `network_guard.py` | Política, cliente HTTPS y barrera de proceso |
| `tor.py` | Cliente Tor por `socks5h` y `tor-check` |
| `connectors.py`, `collect.py`, `registry.py` | Formato de respuestas, entrada de contenido y fuentes |
| `parser.py`, `redact.py`, `ioc.py`, `crypto.py`, `sources.py` | Análisis de texto, credenciales, IOCs y validación onion |
| `database.py`, `changes.py`, `search.py`, `dedup.py` | Persistencia, versiones, búsqueda y duplicados |
| `watch.py`, `notes.py`, `enrich.py` | Vigilancias, anotaciones y CVSS |
| `export.py`, `interop.py`, `report.py`, `custody.py`, `fsutil.py` | Salidas, manifiesto y escritura atómica |
| `cli*.py`, `web*.py`, `static/` | Interfaces |

Las credenciales se redactan **antes** de extraer indicadores y calcular hashes. Las decisiones están en
[DECISIONS.md](DECISIONS.md).

## Limitaciones

- La extracción de IOCs es heurística. Puede confundir versiones como `1.2.3.4` con IPs y omite dominios
  cuyo TLD coincide con una extensión de fichero (`.zip`, `.md`). No extrae IPv6.
- La redacción de credenciales usa patrones y no los cubre todos.
- Las páginas que dependen de JavaScript solo contienen lo que hubiera en el fichero importado.
- RDAP solo cubre los TLD de la lista y no admite IPs.
- Se guardan hasta 1000 registros por respuesta de proveedor.
- La detección de casi duplicados compara todas las páginas entre sí y es poco fiable con menos de 50 palabras.
- Los originales de `--save-raw` y la base de datos no están cifrados: usa cifrado de disco.
- La web es monousuario. Al reiniciarla se pierde el estado de la recopilación en curso.
