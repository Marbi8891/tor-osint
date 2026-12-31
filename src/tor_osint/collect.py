"""Entrada de contenido: documentos importados y respuestas de proveedores registrados.

Ambos caminos comparten el mismo proceso: parseo → redacción de secretos → IOCs y hash →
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

from .config import MAX_ALLOWED_BYTES
from .connectors import render
from .database import PageRecord, latest_snapshot_for_url, store_page
from .dedup import content_hash
from .fsutil import write_atomic
from .ioc import extract_iocs
from .parser import parse_content
from .passive_policy import PassivePolicyError
from .provider_client import ProviderClient, ProviderError
from .redact import redact
from .registry import get_source, list_sources, record_run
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
) -> StoreResult:
    """Ejecuta la consulta guardada de una fuente ``provider`` y guarda la versión obtenida."""
    source = get_source(conn, source_id)
    if source["kind"] != "provider":
        raise ValueError("una referencia no se consulta: importa sus documentos")
    if source["status"] == "retired":
        raise ValueError("la fuente está retirada")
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
        sources = [s for s in list_sources(conn, "active") if s["kind"] == "provider"]
    summary = CollectSummary(skipped=max(0, len(sources) - client.config.max_queries))
    selected = sources[: client.config.max_queries]
    for index, source in enumerate(selected, start=1):
        if on_progress:
            on_progress(index, len(selected), source["name"])
        try:
            summary.stored.append(collect_source(conn, client, source["id"], raw_dir))
        except (ProviderError, ValueError, sqlite3.Error, OSError) as exc:
            log.debug("%s: %s", source["name"], exc)
            summary.failed.append((source["name"], str(exc) or type(exc).__name__))
    return summary
