import json
import os
import sqlite3
import time

import pytest

from conftest import make_onion
from tor_osint import database
from tor_osint.database import (
    SCHEMA_VERSION,
    PageRecord,
    check_integrity,
    connect,
    count_pages,
    ioc_type_counts,
    ioc_values,
    pages_for_ioc,
    status_counts,
    store_page,
)
from tor_osint.dedup import content_hash
from tor_osint.ioc import Ioc


def page(url="http://x.onion/", iocs=None, **kw):
    defaults = dict(source=url, status=200, title="t", text="texto", content_hash="h")
    defaults.update(kw)
    return PageRecord(url=url, iocs=iocs or [], **defaults)


def test_schema_and_indexes(conn):
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert {"pages", "iocs", "idx_pages_content_hash", "idx_iocs_normalized"} <= names
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_connect_creates_parent_dir(tmp_path):
    db = tmp_path / "nested" / "r.db"
    connect(db).close()
    assert db.exists()


def test_store_and_upsert_by_url(conn):
    first = store_page(conn, page(text="uno", fetched_at="2026-01-01T00:00:00+00:00"))
    second = store_page(conn, page(text="dos", status=404, fetched_at="2026-01-02T00:00:00+00:00"))
    assert first == second
    assert count_pages(conn) == 1
    row = conn.execute("SELECT text, status FROM pages").fetchone()
    assert (row["text"], row["status"]) == ("dos", 404)
    assert status_counts(conn) == [(404, 1)]


def test_iocs_stored_with_first_and_last_seen(conn):
    ioc = Ioc("email", "A@B.com", "a@b.com")
    store_page(conn, page(iocs=[ioc], fetched_at="2026-01-01T00:00:00+00:00"))
    store_page(conn, page(iocs=[ioc], fetched_at="2026-02-01T00:00:00+00:00"))
    row = conn.execute("SELECT * FROM iocs").fetchone()
    assert row["first_seen"].startswith("2026-01-01")
    assert row["last_seen"].startswith("2026-02-01")
    assert json.loads(conn.execute("SELECT iocs_json FROM pages").fetchone()[0]) == {
        "email": ["a@b.com"]
    }


def test_stale_iocs_removed_on_recrawl(conn):
    store_page(conn, page(iocs=[Ioc("cve", "CVE-2024-1234", "CVE-2024-1234")]))
    store_page(conn, page(iocs=[Ioc("ipv4", "8.8.8.8", "8.8.8.8")]))
    assert [r["type"] for r in conn.execute("SELECT type FROM iocs")] == ["ipv4"]


def test_ioc_aggregation_and_hash_alias(conn):
    store_page(
        conn, page("http://a.onion/", iocs=[Ioc("md5", "x", "m" * 32), Ioc("cve", "c", "CVE-1")])
    )
    store_page(conn, page("http://b.onion/", iocs=[Ioc("md5", "x", "m" * 32)]))
    assert ("md5", 1, 2) in ioc_type_counts(conn)
    hashes = ioc_values(conn, "hash")
    assert len(hashes) == 1 and hashes[0]["pages"] == 2
    assert [r["url"] for r in pages_for_ioc(conn, ["m" * 32])] == [
        "http://a.onion/",
        "http://b.onion/",
    ]
    assert pages_for_ioc(conn, []) == []


# --- regresiones de la 1.0 -----------------------------------------------------------------


def _page(text, when, iocs=()):
    return PageRecord("http://y/", "s", 200, "t", text, content_hash(text), [], list(iocs), when)


def test_first_seen_is_kept_when_an_ioc_reappears(conn):
    ioc = Ioc("domain", "e.com", "e.com")
    store_page(conn, _page("a", "2026-01-01T00:00:00+00:00", [ioc]))
    store_page(conn, _page("b", "2026-02-01T00:00:00+00:00"))
    assert ioc_values(conn) == []
    store_page(conn, _page("a", "2026-03-01T00:00:00+00:00", [ioc]))
    row = ioc_values(conn)[0]
    assert row["first_seen"].startswith("2026-01") and row["last_seen"].startswith("2026-03")


def test_newer_database_is_refused_untouched(tmp_path):
    path = tmp_path / "r.db"
    conn = connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(ValueError, match="posterior"):
        connect(path)
    raw = sqlite3.connect(path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 99
    raw.close()


def test_opening_does_not_need_the_write_lock(tmp_path):
    path = tmp_path / "r.db"
    connect(path).close()
    writer = sqlite3.connect(path)
    writer.execute("BEGIN IMMEDIATE")
    start = time.monotonic()
    reader = connect(path)
    assert count_pages(reader) == 0 and time.monotonic() - start < 2
    reader.close()
    writer.rollback()
    writer.close()


OLD_SCHEMA = """
CREATE TABLE pages (id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, source TEXT NOT NULL,
    fetched_at TEXT NOT NULL, status INTEGER, title TEXT, text TEXT, content_hash TEXT,
    links_json TEXT, iocs_json TEXT);
INSERT INTO pages VALUES (1, 'u', 's', '2025-01-01', 200, 't', 'x', 'h', '[]', '{}');
PRAGMA user_version = 1;
"""


def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    path = tmp_path / "r.db"
    old = sqlite3.connect(path)
    old.executescript(OLD_SCHEMA)
    old.close()

    def boom(*args):
        raise RuntimeError("corte de luz")

    monkeypatch.setattr(database, "_insert_sightings", boom)
    with pytest.raises(RuntimeError):
        connect(path)
    raw = sqlite3.connect(path)
    tables = {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert tables == {"pages"} and raw.execute("PRAGMA user_version").fetchone()[0] == 1
    raw.close()
    monkeypatch.undo()
    conn = connect(path)  # el reintento termina la migración
    assert check_integrity(conn) == [] and count_pages(conn) == 1
    conn.close()


@pytest.mark.skipif(os.name != "posix", reason="permisos POSIX")
def test_database_file_is_private(tmp_path):
    path = tmp_path / "r.db"
    connect(path).close()
    assert path.stat().st_mode & 0o077 == 0
    path.chmod(0o644)  # creada por una versión anterior
    connect(path).close()
    assert path.stat().st_mode & 0o077 == 0


def test_integrity_check_reports_broken_foreign_keys(conn):
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        "INSERT INTO alerts (watch_id, page_id, content_hash, created_at) VALUES (9, 9, 'h', 'x')"
    )
    assert any("alerts" in problem for problem in check_integrity(conn))


def test_migrated_onion_sources_are_kept_but_paused(tmp_path):
    """Actualizar no debe provocar visitas: el investigador las reactiva."""
    path, onion = tmp_path / "r.db", f"http://{make_onion('m')}.onion/"
    old = sqlite3.connect(path)
    old.executescript(OLD_SCHEMA)
    old.execute("UPDATE pages SET url = ?, source = ?", (onion, onion))
    old.commit()
    old.close()
    conn = connect(path)
    row = conn.execute("SELECT provider, locator, status FROM sources").fetchone()
    assert tuple(row) == ("tor", onion, "paused")
    assert conn.execute("SELECT source_id FROM pages").fetchone()[0] == 1
    conn.close()
