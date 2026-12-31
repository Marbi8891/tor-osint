<p align="center">
  <img src="docs/images/logo.svg" width="88" height="88" alt="">
</p>

<h1 align="center">tor-osint</h1>

<p align="center">
  <strong>Plataforma local de investigación OSINT, pasiva por defecto.</strong><br>
  Importa, versiona, correlaciona y documenta, con evidencias verificables. Por Tor, visita solo las fuentes onion que tú registras.
</p>

<p align="center">
  <a href="https://github.com/Marbi8891/tor-osint/actions/workflows/ci.yml"><img src="https://github.com/Marbi8891/tor-osint/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Marbi8891/tor-osint/actions/workflows/codeql.yml"><img src="https://github.com/Marbi8891/tor-osint/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-3776AB?logo=python&logoColor=white" alt="Python 3.10–3.14">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-green" alt="Licencia MIT"></a>
</p>

<p align="center">
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="docs/MANUAL.md">Manual</a> ·
  <a href="docs/PASSIVE_OSINT.md">Modelo pasivo</a> ·
  <a href="SECURITY.md">Seguridad</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

> **English.** tor-osint is a local OSINT platform, passive by default. You import documents you captured
> yourself, optionally query four registered providers of already-published data and, only when you ask for
> it, visit through Tor the onion sources you registered. It extracts and correlates indicators, tracks
> changes and produces tamper-evident evidence. It does not discover onion services, follow links or
> execute remote content.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/panel-dark.webp">
  <img src="docs/images/panel-light.webp" alt="Panel de tor-osint: fuentes, páginas, IOCs, alertas pendientes y cambios recientes." width="100%">
</picture>

> [!IMPORTANT]
> **Visitar una fuente onion no es pasivo:** el servicio recibe tu petición, aunque Tor oculte tu IP. Por eso
> Tor está desactivado en `collect` y en la web hasta que lo habilitas, y solo actúa sobre fuentes que hayas
> registrado. Una petición por fuente, sin descubrir servicios ni seguir enlaces.

## Qué hace

| | |
|---|---|
| **Entrada pasiva** | Documentos HTML o de texto que importas tú, y consultas opcionales a crt.sh, Internet Archive (índice), RDAP y GDELT. |
| **Tor, a petición** | `crawl` visita las fuentes onion registradas por `socks5h`, con límites de tamaño, tiempo y frecuencia. |
| **13 tipos de IOC** | Emails, dominios, URLs, IPv4, MD5, SHA-1, SHA-256, CVE, onion, Bitcoin, Ethereum, MITRE ATT&CK y huellas PGP. |
| **Fuentes** | Alta, edición, baja, categoría, fiabilidad (escala Admiralty), estado e historial. |
| **Cambios** | Cada captura es una versión: diff por palabras, cambios de indicadores y cronología. |
| **Watchlist** | Términos e IOCs vigilados; una alerta por versión de contenido, con registro histórico. |
| **Correlación** | Búsqueda de texto completo, regex, filtros por fecha, fuente y etiqueta, grafo y duplicados. |
| **Exportación** | JSON, CSV, STIX 2.1 y MISP (validados con `stix2`, `stix2-validator` y `pymisp`) e informe HTML. |
| **Evidencias** | Manifiesto SHA-256 encadenado y ancla externa para detectar manipulaciones. |

## Control de la red

No es una promesa de la documentación; hay cinco controles, con pruebas:

1. **Sin red por defecto.** Los proveedores y Tor se habilitan uno a uno; `crawl` lo hace solo para esa ejecución.
2. **La política construye la URL.** Para cada proveedor e indicador solo existe una URL válida.
3. **Solo dos módulos abren conexiones:** el cliente de proveedores y el de Tor. Un test falla si otro lo intenta.
4. **Barrera de proceso.** El comando instalado bloquea cualquier otra conexión o consulta DNS.
5. **Contenedores aislados.** En Docker, la web y la CLI no llegan a Internet, y `crawl` solo sale por Tor.

Los límites de cada control están en [Modelo pasivo](docs/PASSIVE_OSINT.md).

## Inicio rápido

**Linux o macOS**

```bash
git clone https://github.com/Marbi8891/tor-osint.git && cd tor-osint
python3 -m venv .venv && source .venv/bin/activate
pip install .
tor-osint web --open
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/Marbi8891/tor-osint.git; cd tor-osint
py -m venv .venv; .venv\Scripts\Activate.ps1
pip install .
tor-osint web --open
```

**Docker**

```bash
mkdir -p data results
docker compose up -d --build
docker compose logs web        # copia el enlace con la clave de sesión
```

**Tor** (solo para `crawl`; en Docker va incluido)

```bash
sudo apt install -y tor && sudo systemctl enable --now tor
tor-osint tor-check
```

## Un flujo típico

```bash
tor-osint sources add reference "Foro X" --category foro --reliability C
tor-osint watch add term "acme"
tor-osint import captura.html --source 1 --url https://foro.example/hilo/42
tor-osint sources add tor http://<id-v3>.onion/    # registra; no visita
tor-osint crawl                                    # una petición por fuente, por Tor
tor-osint changes                                  # ¿qué cambió?
tor-osint alerts                                   # coincidencias de la watchlist
tor-osint related CVE-2024-3400 --history          # ¿dónde y cuándo se vio?
tor-osint --providers crtsh query crtsh example.com   # consulta externa, explícita
tor-osint export --format stix && tor-osint report
tor-osint anchor                                   # guarda este valor fuera del equipo
tor-osint verify --anchor <sha256>
```

<details>
<summary><strong>Más capturas</strong>: grafo, diff y detalle de página</summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/graph-dark.webp">
  <img src="docs/images/graph-light.webp" alt="Grafo de correlación entre páginas e indicadores." width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/diff-dark.webp">
  <img src="docs/images/diff-light.webp" alt="Diferencias entre dos versiones de una página." width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/page-dark.webp">
  <img src="docs/images/page-light.webp" alt="Detalle de una página con sus indicadores e historial." width="100%">
</picture>

<sub>Capturas con datos ficticios.</sub>
</details>

## Desarrollo

```bash
make install    # pip install -e ".[dev]"
make check      # lint + tests, sin red
```

Guía en [CONTRIBUTING.md](CONTRIBUTING.md). Decisiones de diseño en [docs/DECISIONS.md](docs/DECISIONS.md).

## Limitaciones principales

- Consultar un proveedor le revela tu IP y el indicador.
- La integridad local no es autenticidad: sin un ancla guardada fuera, quien controle el equipo puede rehacer el manifiesto.
- La extracción de IOCs y la redacción de credenciales son heurísticas.
- La interfaz web es local y para una sola persona.

Lista completa en el [manual](docs/MANUAL.md#limitaciones).

## Licencia

[MIT](LICENSE) © Mrabeh Fathi
