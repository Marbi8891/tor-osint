"""Registro de fuentes: alta, edición, baja, clasificación, estado e historial.

Una fuente ``provider`` es una consulta guardada: proveedor registrado + indicador, o ``tor`` +
URL onion que se visita con ``crawl`` o ``collect`` si ese origen está habilitado. Una
fuente ``reference`` describe el origen de documentos importados a mano: su ``locator`` es
solo un dato y ningún módulo lo usa como destino de red.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .config import TOR
from .database import audit, utc_now
from .passive_policy import PROVIDERS, privacy_notice, query_indicator
from .redact import redact
from .sources import (
    SourceLoadResult,
    is_valid_onion_url,
    normalize_onion_url,
    parse_sources,
)

STATUSES = ("active", "paused", "retired")
# Escala Admiralty (OTAN) de fiabilidad de la fuente.
RELIABILITY = {
    "A": "fiable",
    "B": "normalmente fiable",
    "C": "bastante fiable",
    "D": "normalmente no fiable",
    "E": "no fiable",
    "F": "sin valorar",
}
MAX_NAME = 200
MAX_LOCATOR = 2_000
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value: str, what: str, max_len: int) -> str:
    value = redact(value.strip())
    if not value or len(value) > max_len or _CONTROL_RE.search(value):
        raise ValueError(f"{what} no válido (1-{max_len} caracteres, sin caracteres de control)")
    return value


def add_source(
    conn: sqlite3.Connection,
    kind: str,
    locator: str,
    *,
    provider: str | None = None,
    name: str | None = None,
    category: str | None = None,
    reliability: str = "F",
) -> int:
    """Da de alta una fuente y devuelve su id. No realiza ninguna conexión."""
    if kind == "provider":
        if provider == TOR:
            if len(locator) > MAX_LOCATOR or not is_valid_onion_url(locator):
                raise ValueError("no es una URL .onion válida")
            locator = normalize_onion_url(locator)
        else:
            locator = query_indicator(provider or "", locator)
        name = name or f"{provider}: {locator}"[:MAX_NAME]
    elif kind == "reference":
        if provider:
            raise ValueError("una referencia no tiene proveedor")
        locator = _clean(locator, "origen", MAX_LOCATOR)
        name = name or locator[:MAX_NAME]
    else:
        raise ValueError("tipo de fuente no válido (provider o reference)")
    fields = _validated({"name": name, "category": category, "reliability": reliability})
    now = utc_now()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO sources (kind, name, provider, locator, category, reliability,
                                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    kind,
                    fields["name"],
                    provider,
                    locator,
                    fields["category"],
                    fields["reliability"],
                    now,
                    now,
                ),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("ya existe una fuente con ese nombre o esa consulta") from exc
    source_id = int(cur.lastrowid or 0)
    audit(conn, "source.add", source_id=source_id, kind=kind, provider=provider, locator=locator)
    return source_id


def _validated(changes: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in changes.items():
        if key == "name":
            out[key] = _clean(str(value), "nombre", MAX_NAME)
        elif key == "category":
            out[key] = _clean(str(value), "categoría", 60) if value else None
        elif key == "reliability":
            out[key] = str(value).upper()
            if out[key] not in RELIABILITY:
                raise ValueError("fiabilidad no válida (A-F)")
        elif key == "status":
            if value not in STATUSES:
                raise ValueError(f"estado no válido ({', '.join(STATUSES)})")
            out[key] = value
        else:
            raise ValueError(f"campo no editable: {key}")
    return out


def update_source(conn: sqlite3.Connection, source_id: int, **changes: Any) -> None:
    """Modifica nombre, categoría, fiabilidad o estado.

    El proveedor y el indicador no se editan: cambiarían el significado de las evidencias ya
    recopiladas. Para otra consulta se da de alta otra fuente.
    """
    fields = _validated(changes)
    if not fields:
        raise ValueError("no hay cambios que aplicar")
    before = get_source(conn, source_id)
    assignments = ", ".join(f"{key} = ?" for key in fields)
    try:
        with conn:
            conn.execute(
                f"UPDATE sources SET {assignments}, updated_at = ? WHERE id = ?",  # noqa: S608
                (*fields.values(), utc_now(), source_id),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("ya existe una fuente con ese nombre") from exc
    audit(
        conn,
        "source.update",
        source_id=source_id,
        changes={k: [before[k], v] for k, v in fields.items() if before[k] != v},
    )


def remove_source(conn: sqlite3.Connection, source_id: int) -> None:
    """Elimina la fuente. Las páginas ya recopiladas se conservan como evidencia."""
    source = get_source(conn, source_id)
    pages = conn.execute("SELECT COUNT(*) FROM pages WHERE source_id = ?", (source_id,)).fetchone()[
        0
    ]
    with conn:
        conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))
    audit(conn, "source.remove", source_id=source_id, name=source["name"], pages_kept=int(pages))


def get_source(conn: sqlite3.Connection, source_id: int) -> sqlite3.Row:
    """Una fuente por id; ``ValueError`` si no existe."""
    row = conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)).fetchone()
    if row is None:
        raise ValueError("fuente no encontrada")
    return row


def list_sources(conn: sqlite3.Connection, status: str | None = None) -> list[sqlite3.Row]:
    """Fuentes con el número de páginas que aportan."""
    return conn.execute(
        """
        SELECT s.*, COUNT(p.id) AS pages
        FROM sources s LEFT JOIN pages p ON p.source_id = s.id
        WHERE ? IS NULL OR s.status = ?
        GROUP BY s.id ORDER BY s.status, s.name
        """,
        (status, status),
    ).fetchall()


def source_history(conn: sqlite3.Connection, source_id: int) -> list[dict[str, Any]]:
    """Altas, cambios, recopilaciones e importaciones de una fuente (también si se eliminó)."""
    rows = conn.execute(
        """
        SELECT at, actor, action, details_json FROM audit_log
        WHERE action LIKE 'source.%' AND json_extract(details_json, '$.source_id') = ?
        ORDER BY id DESC
        """,
        (source_id,),
    ).fetchall()
    return [
        {"at": r["at"], "actor": r["actor"], "action": r["action"],
         "details": json.loads(r["details_json"])}
        for r in rows
    ]  # fmt: skip


def record_run(conn: sqlite3.Connection, source_id: int, result: str, **details: Any) -> None:
    """Anota el resultado de una recopilación o importación en la fuente y en la auditoría."""
    with conn:
        conn.execute(
            "UPDATE sources SET last_run_at = ?, last_result = ? WHERE id = ?",
            (utc_now(), result[:300], source_id),
        )
    audit(conn, "source.run", source_id=source_id, result=result[:300], **details)


def import_legacy_sources(
    conn: sqlite3.Connection, lines: list[str]
) -> tuple[int, SourceLoadResult]:
    """Registra las URLs de un ``sources.txt`` como fuentes Tor. No las visita."""
    parsed = parse_sources(lines)
    known = {r[0] for r in conn.execute("SELECT locator FROM sources WHERE provider = ?", (TOR,))}
    added = 0
    for url in parsed.valid:
        if url not in known:
            add_source(conn, "provider", url, provider=TOR)
            added += 1
    return added, parsed


def network_notice(source: sqlite3.Row) -> str:
    """Quién recibirá la conexión, y qué, si se consulta ``source``."""
    if source["provider"] == TOR:
        return (
            f"Tor: el servicio {source['locator']} recibirá una petición. No es pasivo. "
            "Si Tor falla no se intenta una conexión directa."
        )
    return privacy_notice(source["provider"], source["locator"])


def provider_catalog(enabled: frozenset[str]) -> list[dict[str, Any]]:
    """Proveedores registrados y si están habilitados en esta ejecución."""
    return [
        {"id": key, "label": p.label, "hosts": sorted(p.hosts), "enabled": key in enabled,
         "accepts": "término" if p.accepts_terms else "dominio",
         "receives": f"{p.operator}: tu IP y el indicador"}
        for key, p in PROVIDERS.items()
    ] + [
        {"id": TOR, "label": "Tor (contacta con el servicio onion)", "hosts": ["*.onion"],
         "enabled": TOR in enabled, "accepts": "URL .onion",
         "receives": "El servicio onion: tu petición, sin tu IP"}
    ]  # fmt: skip
