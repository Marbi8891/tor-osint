"""Registro de fuentes, importación de documentos y consultas guardadas."""

import hashlib

import pytest

from conftest import CRTSH, make_onion
from tor_osint.changes import page_history, timeline
from tor_osint.collect import collect_all, collect_source, import_document
from tor_osint.config import MAX_ALLOWED_BYTES, Config
from tor_osint.connectors import render
from tor_osint.database import get_page, ioc_history, ioc_values
from tor_osint.passive_policy import PassivePolicyError
from tor_osint.provider_client import ProviderClient, ProviderError, ProviderResponse
from tor_osint.registry import (
    add_source,
    get_source,
    import_legacy_sources,
    list_sources,
    remove_source,
    source_history,
    update_source,
)

ONLINE = Config(providers=frozenset({"crtsh"}), max_queries=2)


def test_source_lifecycle_and_history(conn):
    sid = add_source(conn, "reference", "Foro X", category="foro", reliability="c")
    update_source(conn, sid, status="paused", name="Foro X (2026)")
    row = get_source(conn, sid)
    assert (row["name"], row["status"], row["reliability"]) == ("Foro X (2026)", "paused", "C")
    remove_source(conn, sid)
    assert list_sources(conn) == []
    actions = [e["action"] for e in source_history(conn, sid)]
    assert actions == ["source.remove", "source.update", "source.add"]


def test_source_validation(conn):
    sid = add_source(conn, "provider", "Example.com", provider="crtsh")
    assert get_source(conn, sid)["locator"] == "example.com"
    for args in (
        ("provider", "example.com", {"provider": "crtsh"}),  # duplicada
        ("provider", "example.com", {"provider": "shodan"}),
        ("provider", f"{make_onion('r')}.onion", {"provider": "crtsh"}),
        ("reference", "x", {"provider": "crtsh"}),
        ("reference", "a\nb", {}),
        ("reference", "", {}),
        ("reference", "x", {"reliability": "Z"}),
        ("otra", "x", {}),
    ):
        with pytest.raises(ValueError):
            add_source(conn, args[0], args[1], **args[2])
    with pytest.raises(ValueError):
        update_source(conn, sid, locator="otro.com")  # el indicador no se edita
    with pytest.raises(ValueError):
        update_source(conn, sid, status="borrada")
    with pytest.raises(ValueError):
        update_source(conn, sid)
    with pytest.raises(ValueError):
        remove_source(conn, 99)


def test_import_versions_redacts_and_keeps_original_hash(conn, tmp_path):
    sid = add_source(conn, "reference", "Foro X")
    url = f"http://{make_onion('i')}.onion/hilo"
    first = b"<title>T</title><p>ops@example.com:hunter22 CVE-2024-1234</p><script>x()</script>"
    a = import_document(conn, first, "C:\\capturas\\a.html", sid, url=url)
    assert a.new and a.iocs >= 2
    page = get_page(conn, a.page_id)
    assert "hunter22" not in page["text"] and "x()" not in page["text"]
    assert page["url"] == url and page["source_id"] == sid
    b = import_document(conn, first + b"<p>nuevo</p>", "a.html", sid, url=url, raw_dir=tmp_path)
    assert (b.page_id, b.new, b.changes) == (a.page_id, False, ["contenido"])
    history = page_history(conn, a.page_id)
    assert history[1]["raw_sha256"] == hashlib.sha256(first).hexdigest()
    assert len(list(tmp_path.iterdir())) == 1  # el original solo se guarda si se pide
    remove_source(conn, sid)  # eliminar la fuente conserva la evidencia
    assert get_page(conn, a.page_id)["source_id"] is None
    assert get_page(conn, a.page_id)["source"] == "Foro X"


@pytest.mark.parametrize(
    ("content", "name"),
    [
        (b"", "a.html"),
        (b"MZ\x00\x01", "a.txt"),
        (b"hola", "a.exe"),
        (b"hola", "sin-extension"),
        (b"a" * (MAX_ALLOWED_BYTES + 1), "a.txt"),
    ],
)
def test_import_rejects_unsupported_documents(conn, content, name):
    sid = add_source(conn, "reference", "x")
    with pytest.raises(ValueError):
        import_document(conn, content, name, sid)


def test_collect_provider_source(conn, provider):
    sid = add_source(conn, "provider", "example.com", provider="crtsh")
    client = ProviderClient(ONLINE)
    first = collect_source(conn, client, sid)
    assert first.new and provider["calls"] == ["https://crt.sh/?q=example.com&output=json"]
    assert {r["value"] for r in ioc_values(conn, "domain")} == {"example.com", "www.example.com"}
    assert collect_source(conn, client, sid).changes == []
    provider["data"]["crt.sh"] = [*CRTSH, {**CRTSH[0], "name_value": "new.example.com"}]
    assert collect_source(conn, client, sid).changes == ["contenido"]
    assert get_source(conn, sid)["last_result"] == "ok"


def test_collect_all_only_active_and_limited(conn, provider):
    for name in ("a.com", "b.com", "c.com", "d.com"):
        add_source(conn, "provider", name, provider="crtsh")
    update_source(conn, 1, status="paused")
    add_source(conn, "reference", "Foro")
    summary = collect_all(conn, ProviderClient(ONLINE))
    assert len(provider["calls"]) == 2 and summary.skipped == 1
    assert "a.com" not in "".join(provider["calls"])
    update_source(conn, 1, status="retired")
    assert "retirada" in collect_all(conn, ProviderClient(ONLINE), [1]).failed[0][1]
    assert "no se consulta" in collect_all(conn, ProviderClient(ONLINE), [5]).failed[0][1]


def test_collect_failures_are_recorded(conn, provider):
    sid = add_source(conn, "provider", "example.com", provider="crtsh")
    with pytest.raises(PassivePolicyError):
        collect_source(conn, ProviderClient(Config()), sid)
    assert provider["calls"] == []
    provider["data"]["crt.sh"] = {"inesperado": 1}
    with pytest.raises(ProviderError):
        collect_source(conn, ProviderClient(ONLINE), sid)
    assert get_source(conn, sid)["last_result"].startswith("error: estructura")


def test_legacy_list_becomes_tor_sources(conn):
    onion = f"http://{make_onion('l')}.onion/"
    added, parsed = import_legacy_sources(conn, ["# x", onion, "http://example.com/"])
    assert added == 1 and len(parsed.rejected) == 1
    source = list_sources(conn)[0]
    assert (source["provider"], source["locator"]) == ("tor", onion)
    assert import_legacy_sources(conn, [onion])[0] == 0


def _render(provider, data):
    return render(ProviderResponse(provider, "example.com", "https://x/", 200, b"", data))[1]


def test_connectors_are_deterministic_and_minimise_personal_data():
    rows = [["original", "timestamp", "statuscode"], ["http://b/", "2", "200"], ["http://a/", "1"]]
    text = _render("internet_archive", rows)
    assert text.splitlines()[0].startswith("http://a/")
    assert text == _render("internet_archive", [rows[0], rows[2], rows[1]])
    assert _render("internet_archive", []) == "Sin registros en el proveedor."
    rdap = {
        "objectClassName": "domain",
        "ldhName": "EXAMPLE.COM",
        "status": ["active"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14"},
            {"eventAction": "last update of RDAP database", "eventDate": "ahora"},
        ],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Lab SL"]]]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Ana P."]]]},
        ],
    }
    text = _render("rdap", rdap)
    assert "Lab SL" in text and "Ana P." not in text and "last update" not in text
    article = {"title": "T\nx", "url": "https://n.example/1", "domain": "n.example"}
    assert "T x | https://n.example/1" in _render("gdelt", {"articles": [article]})
    assert _render("gdelt", {}) == "Sin registros en el proveedor."


@pytest.mark.parametrize("name", ["crtsh", "internet_archive", "rdap", "gdelt"])
@pytest.mark.parametrize("data", [None, 1, "x", {"a": 1}, [1], [["x"]], [None]])
def test_connectors_reject_unexpected_structures(name, data):
    with pytest.raises(ProviderError):
        _render(name, data)


def test_ioc_reappearing_keeps_first_seen_and_history(conn):
    sid = add_source(conn, "reference", "x")
    url = "https://foro.example/1"
    for body in (b"CVE-2024-1234", b"nada", b"CVE-2024-1234 otra vez"):
        import_document(conn, body, "a.txt", sid, url=url)
        conn.execute("UPDATE snapshots SET fetched_at = fetched_at")
    history = ioc_history(conn, ["CVE-2024-1234"])
    assert [h["snapshot_id"] for h in history] == [3, 1] and history[0]["current"]
    kinds = {e["kind"] for e in timeline(conn)}
    assert kinds == {"version", "action"}


def test_advanced_ioc_filters(conn):
    a, b = add_source(conn, "reference", "a"), add_source(conn, "reference", "b")
    import_document(conn, b"evil.example.com 8.8.8.8", "a.txt", a)
    import_document(conn, b"evil.example.com good.example.org", "b.txt", b)
    values = lambda **kw: {r["value"] for r in ioc_values(conn, **kw)}  # noqa: E731
    assert values(match="EVIL") == {"evil.example.com"}
    assert values(min_pages=2) == {"evil.example.com"}
    assert values(source_id=a) == {"evil.example.com", "8.8.8.8"}
    assert values(since="2999-01-01") == set() == values(until="2000-01-01")
    assert values(match="%") == set()  # literal, no comodín
    assert len(values(since="2000-01-01", until="2999-01-01")) == 3
