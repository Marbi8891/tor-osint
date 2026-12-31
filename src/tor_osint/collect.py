"""Entrada de contenido: documentos importados, proveedores registrados y fuentes onion.

Todos los caminos comparten el mismo proceso: parseo → redacción de secretos → IOCs y hash →
SQLite → watchlist. El orden importa: ningún secreto llega a la base de datos.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .config import MAX_ALLOWED_BYTES, TOR
from .connectors import render
from .database import PageRecord, audit, latest_snapshot_for_url, store_page
from .dedup import content_hash
from .fsutil import write_atomic
from .ioc import extract_iocs
from .parser import parse_content
from .passive_policy import PassivePolicyError
from .provider_client import ProviderClient, ProviderError
from .redact import redact
from .registry import get_source, list_sources, record_run
from .tor import TorClient
from .watch import scan_page

log = logging.getLogger(__name__)

HTML_SUFFIXES = (".html", ".htm", ".xhtml")
TEXT_SUFFIXES = (".txt", ".md", ".log", ".csv", ".json")


@dataclass(frozen=True)
class StoreResult:
    """Resultado de guardar una versión."""

    page_id: int
    url: str
    new: bool
    changes: list[str]
    alerts: int
    iocs: int


@dataclass
class CollectSummary:
    """Resumen de una ejecución de ``collect``."""

    stored: list[StoreResult] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    skipped: int = 0


def save_raw(raw_dir: Path, content: bytes) -> str:
    """Guarda el original comprimido (SIN redactar, permisos 0600) y devuelve su SHA-256."""
    digest = hashlib.sha256(content).hexdigest()
    target = raw_dir / f"{digest}.gz"
    if not target.exists():
        buffer = io.BytesIO()
        with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz:
            gz.write(content)
        write_atomic(target, buffer.getvalue())
    return digest


def _store(conn: sqlite3.Connection, record: PageRecord) -> StoreResult:
    previous = latest_snapshot_for_url(conn, record.url)
    changes = []
    if previous is not None:
        if previous["status"] != record.status:
            changes.append("status")
        if (previous["title"] or "") != record.title:
            changes.append("título")
        if previous["content_hash"] != record.content_hash:
            changes.append("contenido")
    page_id = store_page(conn, record)
    alerts = scan_page(conn, page_id)
    return StoreResult(page_id, record.url, previous is None, changes, alerts, len(record.iocs))


def import_document(
    conn: sqlite3.Connection,
    content: bytes,
    filename: str,
    source_id: int,
    *,
    url: str | None = None,
    raw_dir: Path | None = None,
) -> StoreResult:
    """Importa un documento capturado por el investigador. No realiza ninguna conexión.

    ``url`` es la dirección que se atribuye al documento (solo un dato). Importar otra vez con
    la misma dirección crea una versión nueva, comparable con la anterior.
    """
    if not content:
        raise ValueError("el documento está vacío")
    if len(content) > MAX_ALLOWED_BYTES:
        raise ValueError(f"documento demasiado grande (máx. {MAX_ALLOWED_BYTES} bytes)")
    name = Path(filename.replace("\\", "/")).name[:200] or "documento"
    suffix = Path(name).suffix.lower()
    if suffix not in HTML_SUFFIXES + TEXT_SUFFIXES:
        raise ValueError(
            f"formato no admitido: {suffix or 'sin extensión'} "
            f"(admitidos: {', '.join(HTML_SUFFIXES + TEXT_SUFFIXES)})"
        )
    if b"\x00" in content[:4096] and not content.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("el documento parece binario")
    source = get_source(conn, source_id)
    label = redact((url or "").strip()) or f"import:{name}"
    if len(label) > 2_000 or any(ord(ch) < 32 for ch in label):
        raise ValueError("dirección de origen no válida")

    html = suffix in HTML_SUFFIXES
    parsed = parse_content(label, content, "text/html" if html else "text/plain")
    title, text = redact(parsed.title) or name, redact(parsed.text)
    links = [redact(link) for link in parsed.links]
    record = PageRecord(
        url=label,
        source=source["name"],
        source_id=source_id,
        status=None,
        title=title,
        text=text,
        content_hash=content_hash(text),
        links=links,
        iocs=extract_iocs(f"{title}\n{text}", links),
        raw_sha256=hashlib.sha256(content).hexdigest(),
    )
    if raw_dir is not None:
        save_raw(raw_dir, content)
    result = _store(conn, record)
    record_run(
        conn,
        source_id,
        "documento importado",
        page_id=result.page_id,
        file=name,
        sha256=record.raw_sha256,
        bytes=len(content),
        raw_saved=raw_dir is not None,
    )
    return result


def collect_source(
    conn: sqlite3.Connection,
    client: ProviderClient,
    source_id: int,
    raw_dir: Path | None = None,
    tor: TorClient | None = None,
) -> StoreResult:
    """Ejecuta la consulta guardada de una fuente ``provider`` y guarda la versión obtenida."""
    source = get_source(conn, source_id)
    if source["kind"] != "provider":
        raise ValueError("una referencia no se consulta: importa sus documentos")
    if source["status"] == "retired":
        raise ValueError("la fuente está retirada")
    if source["provider"] == TOR:
        return _collect_onion(conn, client, source, raw_dir, tor)
    try:
        response = client.query(conn, source["provider"], source["locator"])
        title, text = render(response)
    except (ProviderError, PassivePolicyError) as exc:
        record_run(conn, source_id, f"error: {exc}")
        raise
    title, text = redact(title), redact(text)
    if raw_dir is not None:
        save_raw(raw_dir, response.body)
    result = _store(
        conn,
        PageRecord(
            url=response.url,
            source=source["name"],
            source_id=source_id,
            status=response.status,
            title=title,
            text=text,
            content_hash=content_hash(text),
            iocs=extract_iocs(text),
            raw_sha256=response.sha256,
        ),
    )
    record_run(conn, source_id, "ok", page_id=result.page_id, sha256=response.sha256)
    return result


def _collect_onion(
    conn: sqlite3.Connection,
    client: ProviderClient,
    source: sqlite3.Row,
    raw_dir: Path | None,
    tor: TorClient | None,
) -> StoreResult:
    """Visita por Tor una fuente onion registrada: una petición, sin seguir enlaces."""
    if TOR not in client.config.providers:
        reason = "el origen Tor no está habilitado: usa 'crawl' o --providers tor"
        audit(conn, "tor.rejected", source_id=source["id"], reason=reason)
        raise PassivePolicyError(reason)
    audit(conn, "tor.query", source_id=source["id"], url=source["locator"])
    try:
        result = (tor or TorClient(client.config.tor)).fetch(source["locator"])
        if not result.ok or not result.content:
            raise ProviderError(result.error or "respuesta vacía")
    except (ProviderError, OSError, ValueError) as exc:
        reason = str(exc) or type(exc).__name__
        audit(conn, "tor.error", source_id=source["id"], reason=reason)
        record_run(conn, source["id"], f"error: {reason}")
        raise ProviderError(reason) from exc
    parsed = parse_content(result.final_url, result.content, result.content_type, result.encoding)
    title, text = redact(parsed.title), redact(parsed.text)
    links = [redact(link) for link in parsed.links]
    digest = hashlib.sha256(result.content).hexdigest()
    if raw_dir is not None:
        save_raw(raw_dir, result.content)
    stored = _store(
        conn,
        PageRecord(
            url=result.final_url,
            source=source["name"],
            source_id=source["id"],
            status=result.status,
            title=title,
            text=text,
            content_hash=content_hash(text),
            links=links,
            iocs=extract_iocs(f"{title}\n{text}", links),
            raw_sha256=digest,
        ),
    )
    record_run(
        conn, source["id"], "ok", page_id=stored.page_id, sha256=digest, truncated=result.truncated
    )
    return stored


def runnable_sources(conn: sqlite3.Connection, enabled: frozenset[str]) -> list[sqlite3.Row]:
    """Fuentes activas que se pueden consultar; si no hay nada habilitado, todas las activas."""
    active = [s for s in list_sources(conn, "active") if s["kind"] == "provider"]
    return [s for s in active if s["provider"] in enabled] if enabled else active


def collect_all(
    conn: sqlite3.Connection,
    client: ProviderClient,
    source_ids: list[int] | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
    raw_dir: Path | None = None,
) -> CollectSummary:
    """Consulta una vez cada fuente ``provider`` activa (o las indicadas), sin recursión."""
    if source_ids:
        sources = [get_source(conn, i) for i in dict.fromkeys(source_ids)]
    else:
        sources = runnable_sources(conn, client.config.providers)
    # Cada origen tiene su propio límite: TOR_OSINT_MAX_QUERIES y TOR_MAX_URLS.
    onion = [s for s in sources if s["provider"] == TOR]
    other = [s for s in sources if s["provider"] != TOR]
    selected = other[: client.config.max_queries] + onion[: client.config.tor.max_urls]
    summary = CollectSummary(skipped=len(sources) - len(selected))
    tor: TorClient | None = None
    for index, source in enumerate(selected, start=1):
        if on_progress:
            on_progress(index, len(selected), source["name"])
        try:
            if tor is None and source["provider"] == TOR and TOR in client.config.providers:
                tor = TorClient(client.config.tor)  # uno por ejecución: comparte la pausa
            summary.stored.append(collect_source(conn, client, source["id"], raw_dir, tor))
        except (ProviderError, ValueError, sqlite3.Error, OSError) as exc:
            log.debug("%s: %s", source["name"], exc)
            summary.failed.append((source["name"], str(exc) or type(exc).__name__))
    return summary
