"""Exportación de páginas e IOCs a JSON y CSV."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

from . import __version__
from .database import utc_now
from .fsutil import write_atomic

PAGE_COLUMNS = (
    "id",
    "url",
    "source",
    "fetched_at",
    "status",
    "title",
    "text",
    "content_hash",
    "links",
    "iocs",
)
IOC_COLUMNS = ("id", "type", "value", "normalized_value", "first_seen", "last_seen", "page_id")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _pages(conn: sqlite3.Connection) -> list[dict[str, object]]:
    rows = conn.execute(
        """
        SELECT id, url, source, fetched_at, status, title, text, content_hash,
               links_json, iocs_json
        FROM pages ORDER BY id
        """
    ).fetchall()
    pages = []
    for row in rows:
        item = dict(zip(PAGE_COLUMNS, tuple(row), strict=True))
        item["links"] = json.loads(row["links_json"] or "[]")
        item["iocs"] = json.loads(row["iocs_json"] or "{}")
        pages.append(item)
    return pages


def _iocs(conn: sqlite3.Connection) -> list[dict[str, object]]:
    rows = conn.execute(f"SELECT {', '.join(IOC_COLUMNS)} FROM iocs ORDER BY id").fetchall()  # noqa: S608
    return [dict(row) for row in rows]


def export_json(conn: sqlite3.Connection, output: Path) -> Path:
    """Escribe un único JSON con metadatos, páginas e IOCs."""
    data = {
        "generator": f"tor-osint {__version__}",
        "generated_at": utc_now(),
        "pages": _pages(conn),
        "iocs": _iocs(conn),
    }
    return write_atomic(output, json.dumps(data, ensure_ascii=False, indent=2))


def csv_safe(value: object) -> object:
    """Neutraliza la inyección de fórmulas en hojas de cálculo (CSV injection)."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _csv(columns: tuple[str, ...], rows: list[dict[str, object]]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(columns)
    writer.writerows([csv_safe(row[c]) for c in columns] for row in rows)
    return buffer.getvalue()


def export_csv(conn: sqlite3.Connection, output: Path) -> tuple[Path, Path]:
    """Escribe ``output`` (páginas) y ``<output>_iocs.csv`` (IOCs). Devuelve ambas rutas."""
    iocs_output = output.with_name(f"{output.stem}_iocs{output.suffix or '.csv'}")
    pages = _pages(conn)
    for page in pages:
        page["links"] = json.dumps(page["links"], ensure_ascii=False)
        page["iocs"] = json.dumps(page["iocs"], ensure_ascii=False)
    write_atomic(output, _csv(PAGE_COLUMNS, pages))
    write_atomic(iocs_output, _csv(IOC_COLUMNS, _iocs(conn)))
    return output, iocs_output
