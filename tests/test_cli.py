"""Pruebas de extremo a extremo de la CLI (sin red: el transporte se sustituye)."""

import json

import pytest

from conftest import CRTSH, make_onion
from tor_osint import cli
from tor_osint.tor import TOR_CHECK_URL, TorClient
from torlab import FakeResponse, FakeSession

PAGE = b"""<title>Empresa ACME</title><p>Vulnerable a CVE-2024-1234 desde 8.8.8.8,
contacto sec@example.com. <a href="http://example.net/">x</a></p>"""


@pytest.fixture
def run(tmp_path, monkeypatch, provider, capsys):
    """Ejecuta la CLI en un directorio temporal con dos capturas de laboratorio."""
    monkeypatch.chdir(tmp_path)
    for name in ("a.html", "b.html"):
        (tmp_path / name).write_bytes(PAGE)
    for var in ("TOR_OSINT_PROVIDERS", "TOR_OSINT_DELAY"):
        monkeypatch.delenv(var, raising=False)

    def _run(*argv):
        code = cli.main(list(argv))
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def seeded(run):
    run("sources", "add", "reference", "Foro X", "--category", "foro", "--reliability", "B")
    code, out = run("import", "a.html", "b.html", "--source", "1")
    assert code == 0 and out.count("nueva") == 2
    return run


def test_help_lists_all_commands(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for command in cli.COMMANDS:
        assert command in out


@pytest.mark.parametrize("command", sorted(cli.COMMANDS))
def test_every_command_has_help(command, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([command, "--help"])
    assert exc.value.code == 0


def test_full_workflow(seeded, tmp_path):
    run = seeded
    assert "Resultados: 2" in run("search", "acme")[1]
    _, out = run("regex", "CVE-202[0-9]-[0-9]+")
    assert "CVE-2024-1234" in out and "Páginas con coincidencias: 2" in out
    _, out = run("iocs")
    assert "cve" in out and "email" in out
    domains = run("iocs", "--type", "domain")[1].splitlines()
    assert any(line.split()[3:4] == ["example.com"] for line in domains)
    _, out = run("iocs", "--match", "2024", "--min-pages", "2", "--source", "1")
    assert "CVE-2024-1234" in out and "8.8.8.8" not in out
    assert "listados: 0" in run("iocs", "--min-pages", "3")[1]
    assert "Páginas relacionadas: 2" in run("related", "cve-2024-1234")[1]
    assert "Páginas relacionadas: 2" in run("related", "8.8.8.8")[1]
    assert "Coincidencias registradas: 2" in run("related", "8.8.8.8", "--history")[1]
    assert "Grupos de contenido duplicado: 1" in run("duplicates")[1]

    run("export", "--format", "json")
    data = json.loads((tmp_path / "results" / "results.json").read_text(encoding="utf-8"))
    assert len(data["pages"]) == 2
    run("export", "--format", "csv")
    assert (tmp_path / "results" / "results_iocs.csv").exists()
    code, _ = run("report", "--output", "results/custom.html")
    html = (tmp_path / "results" / "custom.html").read_text(encoding="utf-8")
    assert code == 0 and "Foro X" in html and "normalmente fiable" in html


def test_sources_commands(run, tmp_path):
    code, out = run("sources", "add", "crtsh", "Example.com")
    assert code == 0 and "Fuente 1" in out
    assert run("sources", "add", "crtsh", "example.com")[0] == 2  # duplicada
    assert run("sources", "add", "crtsh", f"{make_onion('c')}.onion")[0] == 2
    assert run("sources", "edit", "1", "--status", "paused", "--name", "CT")[0] == 0
    _, out = run("sources")
    assert "paused" in out and "CT" in out
    assert "Fuentes: 0" in run("sources", "list", "--status", "active")[1]
    (tmp_path / "old.txt").write_text(f"http://{make_onion('d')}.onion/\nhttp://x/\n")
    _, out = run("sources", "import-list", "old.txt")
    assert "Fuentes Tor añadidas: 1" in out and "línea 2" in out
    assert run("sources", "rm", "1")[0] == 0
    assert "Eventos: 3" in run("sources", "history", "1")[1]


def test_query_requires_enabling_the_provider(run, provider):
    code, out = run("query", "crtsh", "example.com")
    assert code == 2 and "desactivadas" in out
    assert provider["calls"] == []
    assert "Fuentes: 0" in run("sources")[1]
    assert "provider.rejected" in run("audit")[1]

    code, out = run("--providers", "crtsh", "query", "crtsh", "example.com")
    assert code == 0 and "nueva" in out and len(provider["calls"]) == 1
    provider["data"]["crt.sh"] = [*CRTSH, {**CRTSH[0], "name_value": "x.example.com"}]
    code, out = run("--providers", "crtsh", "collect")
    assert code == 0 and "cambios: contenido" in out
    assert "HABILITADO" in run("--providers", "crtsh", "providers")[1]
    assert run("--providers", "shodan", "providers")[0] == 2


def test_collect_reports_failures(run, provider):
    assert "No hay fuentes" in run("collect")[1]
    run("sources", "add", "crtsh", "example.com")
    code, out = run("collect")
    assert code == 1 and "desactivadas" in out and provider["calls"] == []


def test_import_errors(run, tmp_path):
    assert run("import", "a.html", "--source", "1")[0] == 2  # fuente inexistente
    run("sources", "add", "reference", "x")
    code, out = run("import", "no-existe.html", "a.html", "--source", "1")
    assert code == 1 and "no-existe.html" in out and "nueva" in out
    assert run("import", "a.html", "b.html", "--source", "1", "--url", "http://x/")[0] == 2


def test_invalid_input_returns_error(run, monkeypatch):
    assert run("regex", "(")[0] == 2
    monkeypatch.setenv("TOR_OSINT_DELAY", "0")
    assert run("iocs")[0] == 2


def test_case_management_commands(run, tmp_path):
    run("sources", "add", "reference", "Foro X")
    code, out = run("watch", "add", "term", "acme", "--label", "empresa")
    assert code == 0 and "Vigilancia 1" in out
    url = ("--source", "1", "--url", "http://lab.example/")
    _, out = run("import", "a.html", *url, "--save-raw")
    assert "alerta(s) nuevas" in out
    assert len(list((tmp_path / "data" / "raw").iterdir())) == 1
    assert "sin cambios" in run("import", "a.html", *url)[1]
    (tmp_path / "a.html").write_bytes(PAGE.replace(b"ACME", b"ACME actualizada"))
    _, out = run("import", "a.html", *url)
    assert "cambios: título" in out

    assert "Páginas con cambios en su última versión: 1" in run("changes")[1]
    assert run("history", "1")[1].count("snapshot") >= 3
    assert "+ actualizada" in run("diff", "1")[1]
    assert run("diff", "1", "--from", "1")[0] == 2
    assert "Contenido modificado" in run("timeline", "--kind", "version")[1]

    assert "Alertas pendientes: 2" in run("alerts")[1]
    assert "revisadas: 2" in run("alerts", "--ack")[1]
    assert "0 pendiente(s) / 2 total" in run("watch", "list")[1]
    assert run("watch", "rm", "1")[0] == 0
    assert "Vigilancias: 0" in run("watch", "list")[1]
    assert "Alertas (todas): 2" in run("alerts", "--all")[1]  # el historial se conserva

    assert "[ACME]" in run("search", "acm")[1]
    assert "Resultados: 1" in run("search", "--substring", "acme")[1]
    assert "Grupos de casi duplicados:" in run("duplicates", "--near")[1]

    assert run("note", "add", "page", "1", "Revisar")[0] == 0
    assert "Revisar" in run("note", "list", "page", "1")[1]
    assert run("note", "list", "page")[0] == 2
    assert run("tag", "add", "ioc", "cve-2024-1234", "prioridad")[0] == 0
    assert "CVE-2024-1234" in run("tag", "list", "prioridad")[1]
    assert "prioridad" in run("tag", "show", "ioc", "CVE-2024-1234")[1]
    assert "CVE-2024-1234" in run("iocs", "--tag", "prioridad")[1]

    _, out = run("audit")
    for action in ("source.run", "watch.add", "alerts.ack", "note.add", "tag.add"):
        assert action in out


def test_exports_manifest_verify_and_anchor(seeded, tmp_path):
    run = seeded
    for fmt in ("json", "csv", "stix", "misp"):
        code, out = run("export", "--format", fmt)
        assert code == 0 and "sha256=" in out
    run("report")
    results = tmp_path / "results"
    code, out = run("verify")
    assert code == 0 and "VERIFICACIÓN CORRECTA: 6 ok" in out and "Sin --anchor" in out
    head = run("anchor")[1].splitlines()[0]
    code, out = run("verify", "--anchor", head)
    assert code == 0 and "ancla reconocida" in out
    code, out = run("verify", "--anchor", "a" * 64)
    assert code == 1 and "NO coincide" in out

    (results / "report.html").write_text("manipulado", encoding="utf-8")
    code, out = run("verify")
    assert code == 1 and "[MODIFICADO] report.html" in out
    _, out = run("audit")
    assert "artifact.export.stix" in out and "verify" in out


def test_database_backup_and_check(seeded, tmp_path):
    run = seeded
    assert "íntegra" in run("db", "check")[1]
    assert run("db", "backup", "copias/r.db")[0] == 0
    assert run("db", "backup", "copias/r.db")[0] == 2  # nunca sobrescribe
    code, out = run("--db", "copias/r.db", "search", "acme")
    assert code == 0 and "Resultados: 2" in out


# --- Tor ------------------------------------------------------------------------------------

ONION = f"http://{make_onion('cli-a')}.onion/"
LINKED = f"http://{make_onion('cli-linked')}.onion/"


@pytest.fixture
def tor(monkeypatch):
    """Sustituye la sesión HTTP; el resto del cliente Tor es el real."""
    body = PAGE + f'<a href="{LINKED}">x</a>'.encode()
    session = FakeSession(
        {
            ONION: FakeResponse(body=body),
            TOR_CHECK_URL: FakeResponse(json_data={"IsTor": True, "IP": "203.0.113.7"}),
        }
    )
    original = TorClient.__init__

    def fake_init(self, config, **_):
        original(self, config, session=session, sleep=lambda s: None)

    monkeypatch.setattr(TorClient, "__init__", fake_init)
    return session


def test_tor_check_hides_ip_by_default(run, tor):
    code, out = run("tor-check")
    assert code == 0 and "IsTor: True" in out and "203.0.113.7" not in out
    assert "203.0.113.7" in run("tor-check", "--show-ip")[1]


def test_crawl_visits_only_registered_sources_once(run, tor):
    code, out = run("crawl")
    assert code == 1 and "No hay fuentes Tor" in out and tor.calls == []
    run("sources", "add", "tor", ONION)
    assert tor.calls == []  # dar de alta no visita
    code, out = run("crawl")
    assert code == 0 and "nueva" in out
    assert [url for url, _ in tor.calls] == [ONION]  # el enlace encontrado no se visita
    assert LINKED in run("iocs", "--type", "onion")[1]
    tor.routes[ONION] = FakeResponse(body=PAGE.replace(b"ACME", b"ACME nueva"))
    assert "cambios: título" in run("crawl")[1]
    assert "tor.query" in run("audit")[1]


def test_crawl_url_registers_the_source(run, tor):
    assert run("crawl", "--url", "http://example.com/")[0] == 2
    assert run("crawl", "--url", ONION)[0] == 0
    assert run("crawl", "--url", ONION)[0] == 0
    assert "Fuentes: 1" in run("sources")[1]


def test_collect_does_not_use_tor_unless_enabled(run, tor):
    run("sources", "add", "tor", ONION)
    code, out = run("collect")
    assert code == 1 and "no está habilitado" in out
    assert "No hay fuentes activas" in run("--providers", "crtsh", "collect")[1]
    assert tor.calls == []
    assert run("--providers", "tor", "collect")[0] == 0 and len(tor.calls) == 1


def test_crawl_reports_failures(run, tor):
    tor.routes.clear()
    code, out = run("crawl", "--url", ONION)
    assert code == 1 and "ConnectionError" in out
    assert "tor.error" in run("audit")[1]


# --- advertencias y simulación -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["crtsh", "internet_archive", "rdap", "gdelt"])
def test_dry_run_shows_the_request_without_sending_it(run, provider, name):
    code, out = run("query", name, "example.com", "--dry-run")
    assert code == 0 and "no se ha enviado nada" in out
    assert "GET https://" in out and "recibirá tu IP" in out and "NO habilitado" in out
    assert provider["calls"] == [] and "Fuentes: 0" in run("sources")[1]


def test_every_external_query_is_preceded_by_a_warning(run, provider, tor):
    _, out = run("--providers", "crtsh", "query", "crtsh", "example.com")
    assert out.index("[AVISO]") < out.index("nueva") and "Sectigo recibirá tu IP" in out
    _, out = run("crawl", "--url", ONION)
    assert "No es pasivo" in out and "no se intenta una conexión directa" in out
    run("tor-check")
    _, out = run("audit", "--network")
    assert "provider.query" in out and "tor.query" in out and "tor.check" in out
    assert "source.add" not in out


def test_each_provider_is_enabled_independently(run, provider):
    run("sources", "add", "crtsh", "example.com")
    run("sources", "add", "gdelt", "acme corp")
    provider["data"]["api.gdeltproject.org"] = {}
    run("--providers", "gdelt", "collect")
    assert len(provider["calls"]) == 1 and "gdelt" in provider["calls"][0]
