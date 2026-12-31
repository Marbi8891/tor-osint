"""STIX 2.1 (validado con la librería oficial de OASIS), MISP y cadena de custodia."""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from tor_osint.custody import anchor, record_artifact, sha256_file, verify_manifest
from tor_osint.database import PageRecord, audit_entries, connect, store_page
from tor_osint.dedup import content_hash
from tor_osint.interop import (
    STIX_UNSUPPORTED,
    build_misp_event,
    build_stix_bundle,
    export_artifacts,
    export_stix,
    stix_timestamp,
)
from tor_osint.ioc import extract_iocs

stix2 = pytest.importorskip("stix2")
from stix2patterns.validator import run_validator  # noqa: E402 - tras importorskip

TEXT = (
    "Contacto ops@example.com en evil-example.com (203.0.113.7), "
    "panel https://evil-example.com/login?x=1 y http://"
    "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/. "
    "Muestras d41d8cd98f00b204e9800998ecf8427e da39a3ee5e6b4b0d3255bfef95601890afd80709 "
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. "
    "Explota CVE-2021-44228 con T1059.001 y TA0001. Pago 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "
    "o 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed. Clave 3AA5 C34B 6E2F 4A9C 1B07  D6E5 2F8B "
    "0C47 1D2A 9F11. Comilla en dominio raro o'brien.example.org"
)


@pytest.fixture
def seeded(conn):
    iocs = extract_iocs(TEXT)
    store_page(
        conn, PageRecord("http://a.onion/", "s", 200, "t", TEXT, content_hash(TEXT), iocs=iocs)
    )
    return conn


def test_stix_timestamp_format():
    assert stix_timestamp("2026-10-08T04:57:53+00:00") == "2026-10-08T04:57:53.000Z"


def test_stix_bundle_is_valid_per_oasis_library(seeded):
    bundle, skipped = build_stix_bundle(seeded)
    parsed = stix2.parse(json.dumps(bundle), allow_custom=False)  # lanza si no es conforme
    types = [o.type for o in parsed.objects]
    assert types[0] == "identity" and types[-1] == "report"
    assert {"indicator", "vulnerability", "attack-pattern"} <= set(types)
    assert skipped == 4  # btc, eth, pgp y la táctica TA0001 no tienen objeto núcleo
    for obj in bundle["objects"]:
        if obj["type"] == "indicator":
            assert run_validator(obj["pattern"]) == [], obj["pattern"]
    refs = set(bundle["objects"][-1]["object_refs"])
    assert refs == {o["id"] for o in bundle["objects"][:-1]}


def test_stix_patterns_by_type(seeded):
    bundle, _ = build_stix_bundle(seeded)
    patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '203.0.113.7']" in patterns
    assert "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']" in patterns
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert f"[file:hashes.'SHA-256' = '{sha256}']" in patterns
    assert any(p.startswith("[url:value = 'http://2gzyxa5") for p in patterns)
    vulns = [o for o in bundle["objects"] if o["type"] == "vulnerability"]
    assert vulns[0]["external_references"][0] == {
        "source_name": "cve",
        "external_id": "CVE-2021-44228",
    }
    attack = {o["name"]: o for o in bundle["objects"] if o["type"] == "attack-pattern"}
    assert attack["T1059.001"]["external_references"][0]["url"].endswith("techniques/T1059/001")
    assert "TA0001" not in attack


def test_stix_escapes_quotes_in_patterns(conn):
    from tor_osint.ioc import Ioc

    value = "http://example.com/a'b\\c"
    store_page(
        conn,
        PageRecord("http://a.onion/", "s", 200, "t", "x", "h", iocs=[Ioc("url", value, value)]),
    )
    bundle, _ = build_stix_bundle(conn)
    pattern = next(o["pattern"] for o in bundle["objects"] if o["type"] == "indicator")
    assert pattern == "[url:value = 'http://example.com/a\\'b\\\\c']"
    assert run_validator(pattern) == []
    stix2.parse(json.dumps(bundle), allow_custom=False)


def test_stix_unsupported_types_constant():
    assert set(STIX_UNSUPPORTED) == {"btc", "eth", "pgp"}


def test_misp_event(seeded):
    event = build_misp_event(seeded)["Event"]
    assert event["distribution"] == "0" and event["published"] is False
    attrs = {(a["type"], a["value"]): a for a in event["Attribute"]}
    assert attrs[("ip-dst", "203.0.113.7")]["to_ids"] is True
    assert attrs[("vulnerability", "CVE-2021-44228")]["category"] == "External analysis"
    assert ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") in attrs
    assert attrs[("text", "T1059.001")]["comment"].startswith("MITRE ATT&CK")
    assert all(a["uuid"] and a["category"] for a in event["Attribute"])
    assert len({a["uuid"] for a in event["Attribute"]}) == len(event["Attribute"])


# --- cadena de custodia ----------------------------------------------------------------


def test_manifest_and_verify(seeded, tmp_path):
    path, _ = export_stix(seeded, tmp_path / "results.stix.json")
    entry = record_artifact(seeded, path, "export.stix")
    assert entry["sha256"] == sha256_file(path) and entry["file"] == "results.stix.json"
    other = tmp_path / "report.html"
    other.write_text("<p>informe</p>", encoding="utf-8")
    record_artifact(seeded, other, "report")
    assert verify_manifest(tmp_path).passed
    assert audit_entries(seeded)[0]["action"] == "artifact.report"

    other.write_text("<p>manipulado</p>", encoding="utf-8")
    path.unlink()
    result = verify_manifest(tmp_path)
    assert not result.passed
    assert result.modified == ["report.html"] and result.missing == ["results.stix.json"]


def test_regenerated_file_supersedes_previous_entry(conn, tmp_path):
    path = tmp_path / "r.json"
    path.write_text("v1", encoding="utf-8")
    record_artifact(conn, path, "export.json")
    path.write_text("v2", encoding="utf-8")
    record_artifact(conn, path, "export.json")
    assert verify_manifest(tmp_path).ok == ["r.json"]


def test_verify_errors(tmp_path):
    with pytest.raises(ValueError):
        verify_manifest(tmp_path)
    (tmp_path / "manifest.json").write_text("{roto", encoding="utf-8")
    with pytest.raises(ValueError):
        verify_manifest(tmp_path)


def test_verify_rejects_manifest_path_traversal(tmp_path):
    outside = tmp_path.parent / "outside-evidence.txt"
    outside.write_text("not evidence", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {"entries": [{"file": "../outside-evidence.txt", "sha256": sha256_file(outside)}]}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ruta de evidencia"):
        verify_manifest(tmp_path)


def test_verify_rejects_absolute_manifest_path(tmp_path):
    outside = tmp_path.parent / "outside-absolute.txt"
    outside.write_text("not evidence", encoding="utf-8")
    (tmp_path / "manifest.json").write_text(
        json.dumps({"entries": [{"file": str(outside), "sha256": sha256_file(outside)}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ruta de evidencia"):
        verify_manifest(tmp_path)


def test_verify_rejects_symlink_outside_manifest_dir(tmp_path):
    outside = tmp_path.parent / "outside-symlink.txt"
    outside.write_text("not evidence", encoding="utf-8")
    link = tmp_path / "linked.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("el entorno no permite crear enlaces simbólicos")
    (tmp_path / "manifest.json").write_text(
        json.dumps({"entries": [{"file": "linked.txt", "sha256": sha256_file(outside)}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="sale del directorio"):
        verify_manifest(tmp_path)


def test_record_artifact_rejects_file_outside_manifest_dir(conn, tmp_path):
    outside = tmp_path.parent / "outside-record.txt"
    outside.write_text("outside", encoding="utf-8")
    with pytest.raises(ValueError, match="dentro del directorio"):
        record_artifact(conn, outside, "report", manifest_dir=tmp_path)


def test_concurrent_artifact_records_are_not_lost(tmp_path):
    database = tmp_path / "audit.db"
    bootstrap = connect(database)
    bootstrap.close()

    def record(index):
        artifact = tmp_path / f"artifact-{index}.txt"
        artifact.write_text(f"artifact {index}", encoding="utf-8")
        conn = connect(database)
        try:
            record_artifact(conn, artifact, "test")
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(record, range(16)))

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["entries"]) == 16
    assert len({entry["file"] for entry in manifest["entries"]}) == 16
    assert verify_manifest(tmp_path).passed


# --- regresiones de la 1.0 -----------------------------------------------------------------


def _evidence(conn, tmp_path, *names):
    for name in names:
        (tmp_path / name).write_text(name, encoding="utf-8")
        record_artifact(conn, tmp_path / name, "test")


def _edit_manifest(tmp_path, change):
    path = tmp_path / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data["entries"])
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    "change",
    [
        lambda entries: entries.pop(0),
        lambda entries: entries.pop(1),
        lambda entries: entries.reverse(),
        lambda entries: entries[1].update(actor="otro"),
        lambda entries: entries[1].pop("chain"),
    ],
    ids=["borrar-primera", "borrar-media", "reordenar", "editar", "quitar-cadena"],
)
def test_tampered_manifest_breaks_the_chain(conn, tmp_path, change):
    _evidence(conn, tmp_path, "a.txt", "b.txt", "c.txt")
    assert verify_manifest(tmp_path).passed
    _edit_manifest(tmp_path, change)
    result = verify_manifest(tmp_path)
    assert result.chain_broken_at and not result.passed
    with pytest.raises(ValueError, match="cadena"):
        _evidence(conn, tmp_path, "d.txt")  # no se añade nada sobre una cadena rota


def test_external_anchor_detects_a_rebuilt_manifest(conn, tmp_path):
    _evidence(conn, tmp_path, "a.txt", "b.txt")
    head, count = anchor(tmp_path)
    assert count == 2
    _evidence(conn, tmp_path, "c.txt")
    assert verify_manifest(tmp_path, head).passed  # un ancla antigua sigue valiendo

    (tmp_path / "manifest.json").unlink()  # rehacer todo desde cero
    _evidence(conn, tmp_path, "a.txt", "c.txt")
    assert verify_manifest(tmp_path).passed  # límite documentado: sin ancla no se detecta
    result = verify_manifest(tmp_path, head)
    assert result.anchor_ok is False and not result.passed
    with pytest.raises(ValueError):
        verify_manifest(tmp_path, "no-es-hash")


def test_truncated_tail_is_detected_by_the_anchor(conn, tmp_path):
    _evidence(conn, tmp_path, "a.txt", "b.txt")
    head, _ = anchor(tmp_path)
    _edit_manifest(tmp_path, lambda entries: entries.pop())
    assert not verify_manifest(tmp_path, head).passed
    assert verify_manifest(tmp_path).unregistered == ["b.txt"]


def test_manifest_from_older_version_is_continued(conn, tmp_path):
    (tmp_path / "old.txt").write_text("x", encoding="utf-8")
    entry = {"file": "old.txt", "kind": "report", "sha256": sha256_file(tmp_path / "old.txt")}
    (tmp_path / "manifest.json").write_text(json.dumps({"entries": [entry]}), encoding="utf-8")
    assert verify_manifest(tmp_path).passed
    _evidence(conn, tmp_path, "new.txt")
    assert verify_manifest(tmp_path).passed
    _edit_manifest(tmp_path, lambda entries: entries[0].update(kind="otro"))
    assert not verify_manifest(tmp_path).passed  # las entradas antiguas quedan protegidas


def test_export_replaces_symlink_instead_of_following_it(seeded, tmp_path):
    victim = tmp_path / "victima.txt"
    victim.write_text("no tocar", encoding="utf-8")
    results = tmp_path / "results"
    results.mkdir()
    try:
        (results / "results.json").symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("el entorno no permite crear enlaces simbólicos")
    export_artifacts(seeded, "json", results / "results.json")
    assert victim.read_text(encoding="utf-8") == "no tocar"
    assert verify_manifest(results).passed


def test_concurrent_exports_match_the_manifest(tmp_path):
    database = tmp_path / "r.db"
    connect(database).close()

    def run(index):
        conn = connect(database)
        try:
            store_page(conn, PageRecord(f"http://{index}/", "s", 200, "t", "x", "h"))
            export_artifacts(conn, "json", tmp_path / "out" / "results.json")
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(run, range(12)))
    result = verify_manifest(tmp_path / "out")
    assert result.passed and result.entries == 12


def test_manifest_lock_works_between_processes(tmp_path):
    code = (
        "import sys; from pathlib import Path\n"
        "from tor_osint.custody import record_artifact\n"
        "from tor_osint.database import connect\n"
        "base = Path(sys.argv[1]); conn = connect(base / f'{sys.argv[2]}.db')\n"
        "for i in range(10):\n"
        "    f = base / 'out' / f'{sys.argv[2]}-{i}.txt'; f.parent.mkdir(exist_ok=True)\n"
        "    f.write_text('x'); record_artifact(conn, f, 'test')\n"
    )
    procs = [
        subprocess.Popen([sys.executable, "-c", code, str(tmp_path), str(n)]) for n in range(3)
    ]
    assert [p.wait(60) for p in procs] == [0, 0, 0]
    result = verify_manifest(tmp_path / "out")
    assert result.passed and result.entries == 30


def test_stix_ids_are_stable_and_report_is_new(seeded):
    first, second = build_stix_bundle(seeded)[0], build_stix_bundle(seeded)[0]
    assert first["objects"][:-1] == second["objects"][:-1]
    assert first["objects"][-1]["id"] != second["objects"][-1]["id"]


def test_stix_bundle_passes_official_validator(seeded):
    """stix2-validator (OASIS): esquemas JSON y requisitos MUST de STIX 2.1, sin conexión."""
    validator = pytest.importorskip("stix2validator")
    bundle, _ = build_stix_bundle(seeded)
    options = validator.ValidationOptions(version="2.1")
    result = validator.validate_string(json.dumps(bundle), options)
    assert result.is_valid, [str(error) for error in result.errors or []]


def test_misp_event_is_accepted_by_pymisp(seeded):
    """pymisp valida tipo, categoría y combinación contra describeTypes de MISP."""
    pymisp = pytest.importorskip("pymisp")
    event = pymisp.MISPEvent()
    source = build_misp_event(seeded)
    event.load(json.loads(json.dumps(source)))
    expected = {(a["type"], a["value"], a["category"]) for a in source["Event"]["Attribute"]}
    assert {(a.type, a.value, a.category) for a in event.attributes} == expected
    allowed = event.describe_types["category_type_mappings"]
    for attribute in event.attributes:
        assert attribute.type in allowed[attribute.category], attribute.type
