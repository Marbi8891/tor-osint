"""Interfaz de línea de comandos de tor-osint."""

from __future__ import annotations

import argparse
import logging
import os
import sqlite3
import sys
import webbrowser
from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from . import __version__, cli_case, cli_sources, network_guard
from .config import Config, ConfigError, TorConfig, load_config, parse_providers
from .custody import save_artifact
from .database import connect, has_fts, ioc_history, ioc_type_counts, ioc_values, pages_for_ioc
from .dedup import DEFAULT_NEAR_DISTANCE, find_duplicates, find_near_duplicates
from .enrich import cve_details
from .interop import export_artifacts
from .ioc import CLI_IOC_TYPES, candidate_normalizations
from .provider_client import ProviderError
from .report import write_report
from .search import HL_END, HL_START, regex_search, search_fts, search_text

log = logging.getLogger("tor_osint")

EPILOG = """\
ejemplos:
  tor-osint sources add reference "Foro X" --category foro --reliability C
  tor-osint import captura.html --source 1 --url https://foro.example/hilo/42
  tor-osint providers
  tor-osint --providers crtsh query crtsh example.com
  tor-osint sources add tor http://<id-v3>.onion/
  tor-osint tor-check
  tor-osint crawl
  tor-osint search "empresa"
  tor-osint iocs --type domain --match acme --min-pages 2
  tor-osint related CVE-2024-1234 --history
  tor-osint export --format stix
  tor-osint anchor
  tor-osint verify --anchor <sha256>
  tor-osint web --open

Solo crawl, tor-check y los orígenes de --providers o TOR_OSINT_PROVIDERS usan la red.
Variables: TOR_OSINT_PROVIDERS, TOR_OSINT_TIMEOUT, TOR_OSINT_DELAY, TOR_OSINT_MAX_BYTES,
TOR_OSINT_MAX_QUERIES; Tor: TOR_SOCKS, TOR_TIMEOUT, TOR_DELAY, TOR_MAX_BYTES, TOR_MAX_URLS
(las opciones de la CLI tienen prioridad sobre el entorno).
"""


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos con todos los subcomandos."""
    parser = argparse.ArgumentParser(
        prog="tor-osint",
        description=(
            "Plataforma local de investigación OSINT pasiva: importa documentos, consulta solo "
            "proveedores registrados que habilites y, si lo pides, visita por Tor las fuentes "
            "onion que hayas registrado."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="más detalle en los logs (-vv para debug)",
    )
    parser.add_argument("--data-dir", type=Path, help="directorio de datos (por defecto: data)")
    parser.add_argument(
        "--db", type=Path, help="ruta de la BD SQLite (por defecto: data/results.db)"
    )
    parser.add_argument(
        "--providers",
        type=parse_providers,
        metavar="LISTA",
        help="proveedores externos habilitados, separados por comas (por defecto: ninguno)",
    )
    parser.add_argument(
        "--results-dir", type=Path, help="directorio de resultados (por defecto: results)"
    )

    sub = parser.add_subparsers(dest="command", required=True, metavar="COMANDO")
    cli_sources.register(sub)

    p = sub.add_parser("search", help="búsqueda de texto completo (FTS5) en títulos y textos")
    p.add_argument("term")
    p.add_argument(
        "--substring",
        action="store_true",
        help="búsqueda literal de subcadena (LIKE) en lugar de FTS5",
    )

    p = sub.add_parser("regex", help="busca una expresión regular en el contenido local")
    p.add_argument("pattern")
    p.add_argument("--max-matches", type=int, default=20, help="coincidencias por página")

    p = sub.add_parser("iocs", help="estadísticas y listado de IOCs")
    p.add_argument(
        "--type",
        choices=CLI_IOC_TYPES,
        help="filtra por tipo (hash = md5+sha1+sha256, crypto = btc+eth)",
    )
    p.add_argument("--limit", type=int, default=50, help="máximo de valores a listar")
    p.add_argument("--match", help="solo valores que contienen este texto")
    p.add_argument("--min-pages", type=int, default=1, help="presentes en al menos N páginas")
    p.add_argument("--since", metavar="FECHA", help="vistos por última vez desde AAAA-MM-DD")
    p.add_argument("--until", metavar="FECHA", help="vistos por primera vez hasta AAAA-MM-DD")
    p.add_argument("--source", type=int, metavar="ID", help="solo de esta fuente")
    p.add_argument("--tag", help="solo IOCs con esta etiqueta")

    p = sub.add_parser("related", help="páginas en las que aparece un IOC concreto")
    p.add_argument("value", help="email, dominio, IP, hash, CVE o URL")
    p.add_argument(
        "--history", action="store_true", help="todas las versiones en las que se vio el IOC"
    )

    p = sub.add_parser("duplicates", help="grupos de URLs con el mismo contenido (SHA-256)")
    p.add_argument(
        "--near", action="store_true", help="casi duplicados por SimHash (mirrors con cambios)"
    )
    p.add_argument(
        "--distance",
        type=int,
        default=DEFAULT_NEAR_DISTANCE,
        help=f"bits de diferencia máximos para --near (por defecto {DEFAULT_NEAR_DISTANCE})",
    )

    p = sub.add_parser("export", help="exporta páginas e IOCs")
    p.add_argument("--format", choices=["json", "csv", "stix", "misp"], default="json")
    p.add_argument(
        "--output", type=Path, help="fichero de salida (por defecto: results/results.<formato>)"
    )

    p = sub.add_parser("web", help="abre la interfaz web local (solo 127.0.0.1)")
    p.add_argument("--host", default="127.0.0.1", help="loopback: 127.0.0.1, localhost o ::1")
    p.add_argument("--port", type=int, default=8765, help="puerto (por defecto: 8765)")
    p.add_argument("--open", action="store_true", help="abre el navegador automáticamente")
    p.add_argument(
        "--container",
        action="store_true",
        help="solo en la imagen Docker: escucha en la interfaz del contenedor",
    )
    p.add_argument(
        "--public-port",
        type=int,
        help="puerto publicado en el anfitrión si difiere de --port (Docker)",
    )

    p = sub.add_parser("report", help="genera un informe HTML local")
    p.add_argument("--output", type=Path, help="por defecto: results/report.html")

    cli_case.register(sub)
    return parser


def setup_logging(verbosity: int) -> None:
    """Configura logging a stderr; stdout queda para los resultados."""
    level = logging.WARNING if verbosity == 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    logging.basicConfig(level=level, format="[%(levelname)s] %(message)s", stream=sys.stderr)


def tor_overrides(args: argparse.Namespace) -> TorConfig:
    """Opciones de red de ``crawl`` y ``tor-check`` sobre las variables ``TOR_*``."""
    options = {
        name: getattr(args, name, None)
        for name in ("socks", "timeout", "delay", "max_bytes", "max_urls")
    }
    return replace(load_config().tor, **{k: v for k, v in options.items() if v is not None})


def make_config(args: argparse.Namespace) -> Config:
    """Combina entorno y opciones de la CLI (la CLI tiene prioridad)."""
    return load_config().with_overrides(
        providers=args.providers,
        data_dir=args.data_dir,
        results_dir=args.results_dir,
        db_path=args.db,
        tor=tor_overrides(args),
    )


# --- comandos ---------------------------------------------------------------


def cmd_search(args: argparse.Namespace, config: Config) -> int:
    with _db(config) as conn:
        use_fts = not args.substring and has_fts(conn)
        rows = search_fts(conn, args.term) if use_fts else search_text(conn, args.term)
    for row in rows:
        print(f"\n[{row['id']}] {row['title'] or '(sin título)'}")
        print(f"    {row['url']}")
        print(f"    HTTP: {row['status']} · Fecha: {row['fetched_at']}")
        if use_fts and row["snippet"]:
            snippet = row["snippet"].replace(HL_START, "[").replace(HL_END, "]")
            print(f"    … {snippet}")
        print(f"    SHA-256: {row['content_hash']}")
    print(f"\nResultados: {len(rows)}")
    return 0


def cmd_regex(args: argparse.Namespace, config: Config) -> int:
    with _db(config) as conn:
        hits = regex_search(conn, args.pattern, args.max_matches)
    for hit in hits:
        print(f"\n[{hit.page_id}] {hit.title or '(sin título)'}")
        print(f"    {hit.url}")
        for match in hit.matches:
            print(f"      - {match}")
    print(f"\nPáginas con coincidencias: {len(hits)}")
    return 0


def cmd_iocs(args: argparse.Namespace, config: Config) -> int:
    filters = {
        "match": args.match,
        "min_pages": args.min_pages,
        "since": args.since,
        "until": args.until,
        "source_id": args.source,
        "tag": args.tag,
    }
    filtered = any(v is not None for k, v in filters.items() if k != "min_pages")
    with _db(config) as conn:
        if args.type is None and not filtered and args.min_pages == 1:
            counts = ioc_type_counts(conn)
            print(f"{'TIPO':<10} {'DISTINTOS':>10} {'APARICIONES':>12}")
            for ioc_type, distinct, total in counts:
                print(f"{ioc_type:<10} {distinct:>10} {total:>12}")
            if not counts:
                print("Sin IOCs almacenados.")
            return 0
        rows = ioc_values(conn, args.type, args.limit, **filters)
        cvss = cve_details(conn, [r["value"] for r in rows if r["type"] == "cve"])
    for row in rows:
        info = cvss.get(row["value"])
        extra = f"  CVSS {info['cvss_score']} {info['severity'] or ''}" if info else ""
        print(
            f"{row['type']:<7} {row['pages']:>4} pág.  {row['value']}{extra}"
            f"  (últ. {row['last_seen']})"
        )
    print(f"\nValores listados: {len(rows)} (límite {args.limit})")
    return 0


def cmd_related(args: argparse.Namespace, config: Config) -> int:
    with _db(config) as conn:
        if args.history:
            seen = ioc_history(conn, candidate_normalizations(args.value))
            for row in reversed(seen):
                state = "presente" if row["current"] else "ya no aparece"
                print(
                    f"{row['seen_at']}  página {row['page_id']} · versión {row['snapshot_id']} · "
                    f"{row['type']} · {state}  {row['url']}"
                )
            print(f"\nCoincidencias registradas: {len(seen)}")
            return 0
        rows = pages_for_ioc(conn, candidate_normalizations(args.value))
    if not rows:
        print("Sin coincidencias en la base de datos local.")
        return 0
    for row in rows:
        print(f"\n[{row['page_id']}] ({row['type']}) {row['title'] or '(sin título)'}")
        print(f"    {row['url']}")
        print(f"    visto: {row['first_seen']} → {row['last_seen']} · HTTP {row['status']}")
    print(f"\nPáginas relacionadas: {len({r['page_id'] for r in rows})}")
    return 0


def cmd_duplicates(args: argparse.Namespace, config: Config) -> int:
    if args.near:
        with _db(config) as conn:
            near = find_near_duplicates(conn, args.distance)
        for group in near:
            print(f"\nGrupo de {len(group.pages)} páginas (hasta {group.max_distance} bits)")
            for page in group.pages:
                print(f"    [{page['id']}] {page['url']}  {str(page['title'])[:60]}")
        print(f"\nGrupos de casi duplicados: {len(near)} (distancia ≤ {args.distance})")
        return 0
    with _db(config) as conn:
        groups = find_duplicates(conn)
    for group in groups:
        print(f"\nSHA-256 {group.content_hash} ({len(group.urls)} URLs)")
        for url, title in zip(group.urls, group.titles, strict=True):
            print(f"    {url}  {title[:60]}")
    print(f"\nGrupos de contenido duplicado: {len(groups)}")
    return 0


EXPORT_NAMES = {
    "json": "results.json",
    "csv": "results.csv",
    "stix": "results.stix.json",
    "misp": "results.misp.json",
}


def cmd_export(args: argparse.Namespace, config: Config) -> int:
    output = args.output or config.results_dir / EXPORT_NAMES[args.format]
    with _db(config) as conn:
        for path, entry in export_artifacts(conn, args.format, output):
            print(f"[+] {path}  sha256={entry['sha256']}")
    return 0


def cmd_report(args: argparse.Namespace, config: Config) -> int:
    output = args.output or config.results_dir / "report.html"
    with _db(config) as conn:
        entry = save_artifact(conn, "report", output.parent, lambda: [write_report(conn, output)])
    print(f"[+] Informe generado: {output}  sha256={entry[0]['sha256']}")
    return 0


def _db(config: Config) -> closing[sqlite3.Connection]:
    """Abre la BD y garantiza su cierre al salir del bloque ``with``."""
    return closing(connect(config.database))


def cmd_web(args: argparse.Namespace, config: Config) -> int:
    from .web import make_server  # import diferido: la CLI no necesita el servidor

    server = make_server(
        config, args.host, args.port, container=args.container, public_port=args.public_port
    )
    host = "127.0.0.1" if args.container else f"[{args.host}]" if ":" in args.host else args.host
    url = f"http://{host}:{args.public_port or server.server_address[1]}/{server.app.login_path()}"
    print(f"[+] Interfaz web en {url}  (Ctrl+C para salir)", flush=True)
    print("[i] El enlace incluye la clave de esta sesión: no lo compartas.", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


COMMANDS = {
    **cli_sources.COMMANDS,
    "search": cmd_search,
    "regex": cmd_regex,
    "iocs": cmd_iocs,
    "related": cmd_related,
    "duplicates": cmd_duplicates,
    "export": cmd_export,
    "report": cmd_report,
    "web": cmd_web,
    **cli_case.COMMANDS,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada: devuelve el código de salida."""
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    try:
        config = make_config(args)
        return COMMANDS[args.command](args, config)
    except (ConfigError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    except (ProviderError, OSError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"[!] Error de base de datos: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] Interrumpido por el usuario", file=sys.stderr)
        return 130


def run() -> None:
    """Punto de entrada instalado: activa los controles de proceso antes de hacer nada."""
    os.umask(0o077)  # base de datos, informes y exportaciones: solo para el usuario
    network_guard.install()
    sys.exit(main())


if __name__ == "__main__":
    run()
