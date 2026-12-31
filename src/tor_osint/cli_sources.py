"""Subcomandos de entrada de datos: fuentes, importación y consultas a proveedores."""

from __future__ import annotations

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .collect import CollectSummary, StoreResult, collect_all, import_document
from .config import MAX_ALLOWED_BYTES, ORIGINS, TOR, Config
from .database import audit, connect
from .passive_policy import (
    PROVIDERS,
    build_provider_request,
    privacy_notice,
    query_indicator,
)
from .provider_client import REQUEST_HEADERS, ProviderClient
from .registry import (
    RELIABILITY,
    STATUSES,
    add_source,
    get_source,
    import_legacy_sources,
    list_sources,
    network_notice,
    provider_catalog,
    remove_source,
    source_history,
    update_source,
)
from .sources import is_valid_onion_url, normalize_onion_url
from .tor import TorClient


def _db(config: Config) -> closing[sqlite3.Connection]:
    return closing(connect(config.database))


def register(sub: Any) -> None:
    """Añade los subcomandos de este módulo al parser principal."""
    sub.add_parser("providers", help="proveedores externos registrados y su estado")

    p = sub.add_parser("sources", help="alta, edición, baja, clasificación e historial")
    ssub = p.add_subparsers(dest="source_cmd", metavar="ACCIÓN")
    s = ssub.add_parser("list", help="lista las fuentes")
    s.add_argument("--status", choices=STATUSES)
    s = ssub.add_parser("add", help="da de alta una fuente (no realiza ninguna conexión)")
    s.add_argument(
        "type",
        choices=[*ORIGINS, "reference"],
        help="proveedor, 'tor' para una URL .onion o 'reference' para documentos",
    )
    s.add_argument("locator", help="dominio, término o URL .onion; origen si es una referencia")
    s.add_argument("--name")
    s.add_argument("--category", help="clasificación libre (foro, prensa, registro…)")
    s.add_argument("--reliability", default="F", choices=RELIABILITY, help="escala Admiralty")
    s = ssub.add_parser("edit", help="modifica nombre, categoría, fiabilidad o estado")
    s.add_argument("source_id", type=int)
    s.add_argument("--name")
    s.add_argument("--category")
    s.add_argument("--reliability", choices=RELIABILITY)
    s.add_argument("--status", choices=STATUSES)
    s = ssub.add_parser("rm", help="elimina una fuente (conserva sus páginas)")
    s.add_argument("source_id", type=int)
    s = ssub.add_parser("history", help="historial de una fuente")
    s.add_argument("source_id", type=int)
    s = ssub.add_parser("import-list", help="registra un sources.txt como fuentes Tor")
    s.add_argument("file", type=Path)

    p = sub.add_parser("import", help="importa documentos capturados por ti (sin red)")
    p.add_argument("files", nargs="+", type=Path, metavar="FICHERO")
    p.add_argument("--source", type=int, required=True, metavar="ID")
    p.add_argument("--url", help="dirección que se atribuye al documento (nunca se visita)")
    p.add_argument(
        "--save-raw",
        action="store_true",
        help="guarda también el original SIN redactar",
    )

    p = sub.add_parser("query", help="consulta un proveedor habilitado y guarda el resultado")
    p.add_argument("provider", choices=PROVIDERS)
    p.add_argument("indicator", help="dominio público (o término, en gdelt)")
    p.add_argument(
        "--dry-run", action="store_true", help="muestra la petición exacta sin enviar nada"
    )

    net = argparse.ArgumentParser(add_help=False)
    group = net.add_argument_group("red / Tor")
    group.add_argument("--socks", help="proxy SOCKS local de Tor host:puerto (TOR_SOCKS)")
    group.add_argument("--timeout", type=int, help="segundos por petición (TOR_TIMEOUT)")
    group.add_argument("--delay", type=float, help="segundos entre peticiones (TOR_DELAY)")
    group.add_argument("--max-bytes", type=int, help="tamaño máximo de respuesta (TOR_MAX_BYTES)")

    p = sub.add_parser("tor-check", parents=[net], help="comprueba que el tráfico sale por Tor")
    p.add_argument("--show-ip", action="store_true", help="muestra la IP de salida de Tor")

    p = sub.add_parser(
        "crawl",
        parents=[net],
        help="visita por Tor las fuentes onion activas, una vez",
    )
    p.add_argument(
        "--url",
        action="append",
        metavar="URL",
        help="solo esta URL .onion, y la registra",
    )
    p.add_argument("--max-urls", type=int, help="máximo de fuentes por ejecución (TOR_MAX_URLS)")
    p.add_argument("--save-raw", action="store_true", help="guarda el original SIN redactar")

    p = sub.add_parser("collect", help="consulta una vez cada fuente activa habilitada")
    p.add_argument("--source", type=int, action="append", metavar="ID", help="solo esta fuente")
    p.add_argument("--save-raw", action="store_true", help="guarda la respuesta original")


def cmd_providers(_args: argparse.Namespace, config: Config) -> int:
    for item in provider_catalog(config.providers):
        state = "HABILITADO" if item["enabled"] else "desactivado"
        print(f"{item['id']:<17} {state:<12} {item['accepts']:<8} {item['label']}")
        print(f"{'':<17} {', '.join(item['hosts'])}")
        print(f"{'':<17} Recibe → {item['receives']}")
    print("\nAl consultar, el proveedor conoce tu IP y el indicador. Detalle: docs/PROVIDERS.md")
    print("Tor contacta con el propio servicio onion: no es una consulta pasiva.")
    return 0


def cmd_sources(args: argparse.Namespace, config: Config) -> int:
    with _db(config) as conn:
        if args.source_cmd == "add":
            reference = args.type == "reference"
            source_id = add_source(
                conn,
                "reference" if reference else "provider",
                args.locator,
                provider=None if reference else args.type,
                name=args.name,
                category=args.category,
                reliability=args.reliability,
            )
            print(f"[+] Fuente {source_id} añadida")
        elif args.source_cmd == "edit":
            fields = ("name", "category", "reliability", "status")
            changes = {f: getattr(args, f) for f in fields if getattr(args, f) is not None}
            update_source(conn, args.source_id, **changes)
            print(f"[+] Fuente {args.source_id} actualizada")
        elif args.source_cmd == "rm":
            remove_source(conn, args.source_id)
            print(f"[+] Fuente {args.source_id} eliminada; sus páginas se conservan")
        elif args.source_cmd == "history":
            events = source_history(conn, args.source_id)
            for event in reversed(events):
                details = {k: v for k, v in event["details"].items() if k != "source_id"}
                print(f"{event['at']}  {event['action']:<14} {details}")
            print(f"\nEventos: {len(events)}")
        elif args.source_cmd == "import-list":
            lines = args.file.read_text(encoding="utf-8").splitlines()
            added, parsed = import_legacy_sources(conn, lines)
            for lineno, _ in parsed.rejected:
                print(f"[x] línea {lineno}: no es una URL .onion válida")
            print(f"[+] Fuentes Tor añadidas: {added}. Visítalas con: tor-osint crawl")
        else:
            rows = list_sources(conn, getattr(args, "status", None))
            for row in rows:
                last = f" · última: {row['last_run_at']} {row['last_result']}" * bool(
                    row["last_run_at"]
                )
                print(
                    f"[{row['id']}] {row['status']:<8} {row['reliability']} "
                    f"{row['provider'] or 'referencia':<17} {row['name']}"
                    f"  ({row['category'] or 'sin categoría'}, {row['pages']} pág.){last}"
                )
            print(f"\nFuentes: {len(rows)}")
    return 0


def _print_result(result: StoreResult) -> None:
    if result.new:
        mark, state = "+", "nueva"
    elif result.changes:
        mark, state = "~", f"cambios: {', '.join(result.changes)}"
    else:
        mark, state = "=", "sin cambios"
    print(f"[{mark}] página {result.page_id} ({state}, {result.iocs} IOCs)  {result.url}")
    if result.alerts:
        print(f"[!] {result.alerts} alerta(s) nuevas de la watchlist: tor-osint alerts")


def cmd_import(args: argparse.Namespace, config: Config) -> int:
    if args.url and len(args.files) > 1:
        raise ValueError("--url solo se puede usar con un único fichero")
    raw_dir = config.raw_dir if args.save_raw else None
    failed = 0
    with _db(config) as conn:
        get_source(conn, args.source)
        for path in args.files:
            try:
                with path.open("rb") as fh:
                    content = fh.read(MAX_ALLOWED_BYTES + 1)
                _print_result(
                    import_document(
                        conn, content, path.name, args.source, url=args.url, raw_dir=raw_dir
                    )
                )
            except (OSError, ValueError) as exc:
                failed += 1
                print(f"[!] {path}: {exc}")
    return 1 if failed else 0


def _warn(_index: int, _total: int, source: sqlite3.Row) -> None:
    """Advertencia visible justo antes de cada conexión."""
    print(f"[AVISO] {network_notice(source)}", flush=True)


def _dry_run(provider: str, indicator: str, config: Config) -> int:
    request = build_provider_request(provider, indicator, config.timeout)
    state = "habilitado" if provider in config.providers else "NO habilitado"
    print("Simulación: no se ha enviado nada, ni siquiera una consulta DNS.\n")
    print(f"GET {request.url}")
    print(f"Host: {urlsplit(request.url).hostname}")
    for name, value in REQUEST_HEADERS.items():
        print(f"{name}: {value}")
    print(f"\n[AVISO] {privacy_notice(provider, indicator)}")
    print(f"Estado del proveedor en esta ejecución: {state}")
    return 0


def cmd_query(args: argparse.Namespace, config: Config) -> int:
    indicator = query_indicator(args.provider, args.indicator)
    if args.dry_run:
        return _dry_run(args.provider, indicator, config)
    with _db(config) as conn:
        row = conn.execute(
            "SELECT id FROM sources WHERE provider = ? AND locator = ?", (args.provider, indicator)
        ).fetchone()
        # Sin el proveedor habilitado no se crea la fuente: el cliente rechaza y audita.
        if row is None and args.provider not in config.providers:
            ProviderClient(config).query(conn, args.provider, indicator)
        source_id = (
            row["id"] if row else add_source(conn, "provider", indicator, provider=args.provider)
        )
        summary = collect_all(conn, ProviderClient(config), [source_id], _warn)
    return _print_summary(summary)


def cmd_tor_check(args: argparse.Namespace, config: Config) -> int:
    print("[AVISO] Se contactará con check.torproject.org a través de Tor.", flush=True)
    with _db(config) as conn:
        audit(conn, "tor.check", host="check.torproject.org")
    status = TorClient(config.tor).check_tor()
    if status.error:
        print(f"[!] No se pudo comprobar Tor vía {config.tor.socks}: {status.error}")
        print("[i] Comprueba el servicio: sudo systemctl status tor")
        return 1
    print(f"[+] IsTor: {status.is_tor}")
    if args.show_ip:
        print(f"[+] IP de salida: {status.ip}")
    return 0 if status.is_tor else 1


def cmd_crawl(args: argparse.Namespace, config: Config) -> int:
    # Escribir "crawl" ya es la habilitación explícita, solo para Tor y solo en esta ejecución.
    client = ProviderClient(config.with_overrides(providers=frozenset({TOR})))
    raw_dir = config.raw_dir if args.save_raw else None
    with _db(config) as conn:
        ids = []
        for url in args.url or []:
            if not is_valid_onion_url(url):
                raise ValueError(f"URL .onion no válida: {url[:200]}")
        for url in args.url or []:
            row = conn.execute(
                "SELECT id FROM sources WHERE provider = ? AND locator = ?",
                (TOR, normalize_onion_url(url)),
            ).fetchone()
            ids.append(row["id"] if row else add_source(conn, "provider", url, provider=TOR))
        summary = collect_all(conn, client, ids, _warn, raw_dir)
    if not summary.stored and not summary.failed:
        print("No hay fuentes Tor activas. Añade una: tor-osint sources add tor http://….onion/")
        return 1
    return _print_summary(summary)


def cmd_collect(args: argparse.Namespace, config: Config) -> int:
    raw_dir = config.raw_dir if args.save_raw else None
    with _db(config) as conn:
        summary = collect_all(conn, ProviderClient(config), args.source, _warn, raw_dir)
    if not summary.stored and not summary.failed:
        print("No hay fuentes activas para los orígenes habilitados: tor-osint sources")
        return 0
    return _print_summary(summary)


def _print_summary(summary: CollectSummary) -> int:
    for result in summary.stored:
        _print_result(result)
    for name, reason in summary.failed:
        print(f"[!] {name}: {reason}")
    if summary.skipped:
        print(f"[i] {summary.skipped} fuentes omitidas por el límite de la ejecución")
    print(f"\nGuardadas: {len(summary.stored)} · Fallidas: {len(summary.failed)}")
    return 1 if summary.failed else 0


COMMANDS = {
    "providers": cmd_providers,
    "sources": cmd_sources,
    "import": cmd_import,
    "query": cmd_query,
    "collect": cmd_collect,
    "crawl": cmd_crawl,
    "tor-check": cmd_tor_check,
}
