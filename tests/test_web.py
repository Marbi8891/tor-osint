"""Pruebas de la interfaz web: servidor real en un puerto libre, proveedor simulado."""

from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import threading
import time
from pathlib import Path

import pytest

from tor_osint.config import Config
from tor_osint.web import GET_ROUTES, POST_ROUTES, RequestHandler, is_loopback, make_server

PAGE = b"""<title>&lt;img src=x onerror=alert(1)&gt; ACME</title>
<p>CVE-2024-1234 en 8.8.8.8, contacto sec@example.com:hunter22
<a href="http://example.net/x">m</a></p>"""


def start(config):
    srv = make_server(config, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    return srv


@pytest.fixture
def server(tmp_path, provider):
    config = Config(
        data_dir=tmp_path / "data",
        results_dir=tmp_path / "results",
        providers=frozenset({"crtsh"}),
    )
    srv = start(config)
    yield srv
    srv.shutdown()
    srv.server_close()


class Client:
    def __init__(self, srv):
        self.port = srv.server_address[1]
        self.token = srv.app.csrf_token
        self.host = f"127.0.0.1:{self.port}"
        self.cookie = f"{srv.app.cookie_name}={srv.app.session_id}"

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Host": self.host, "Cookie": self.cookie}
        payload = None
        if method == "POST":
            hdrs.update({"Content-Type": "application/json", "X-CSRF-Token": self.token})
            payload = json.dumps(body or {})
        hdrs.update(headers or {})
        conn.request(method, path, body=payload, headers=hdrs)
        res = conn.getresponse()
        raw = res.read()
        conn.close()
        return res, raw

    def json(self, method, path, body=None, headers=None):
        res, raw = self.request(method, path, body, headers)
        return res.status, json.loads(raw)

    def seed(self):
        """Dos páginas con el mismo contenido, importadas como haría el navegador."""
        _, source = self.json("POST", "/api/sources", {"locator": "Foro de laboratorio"})
        for path in ("a", "b"):
            status, result = self.upload(PAGE, source["id"], f"http://lab.example/{path}")
            assert status == 200, result
        return source["id"]

    def upload(self, content, source_id, url=None, filename="captura.html"):
        body = {
            "id": source_id,
            "filename": filename,
            "content": base64.b64encode(content).decode(),
            "url": url,
        }
        return self.json("POST", "/api/import", body)

    def collect_and_wait(self, body=None):
        status, _ = self.json("POST", "/api/collect", {"acknowledged": True, **(body or {})})
        assert status == 202
        for _ in range(200):
            _, job = self.json("GET", "/api/collect")
            if job["state"] != "running":
                return job
            time.sleep(0.02)
        raise AssertionError("la recopilación no terminó")


@pytest.fixture
def client(server):
    return Client(server)


# --- seguridad --------------------------------------------------------------


def test_only_loopback_allowed(tmp_path):
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.10")
    with pytest.raises(ValueError):
        make_server(Config(data_dir=tmp_path), "0.0.0.0", 0)


def test_index_has_csrf_token_and_security_headers(client):
    res, raw = client.request("GET", "/")
    html = raw.decode()
    assert res.status == 200
    assert client.token in html and "{{CSRF_TOKEN}}" not in html
    csp = res.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert res.getheader("X-Frame-Options") == "DENY"
    assert res.getheader("X-Content-Type-Options") == "nosniff"


def test_static_whitelist(client):
    res, _ = client.request("GET", "/static/app.js")
    assert res.status == 200 and res.getheader("Content-Type").startswith("text/javascript")
    for path in ("/static/../web.py", "/static/index.html", "/static/%2e%2e/cli.py", "/etc/passwd"):
        res, _ = client.request("GET", path)
        assert res.status == 404, path


def test_dns_rebinding_host_rejected(client):
    res, _ = client.request("GET", "/api/summary", headers={"Host": "evil.example:80"})
    assert res.status == 421


def test_post_requires_csrf_token(client):
    status, data = client.json("POST", "/api/sources", {"locator": "x"}, {"X-CSRF-Token": "malo"})
    assert status == 403 and "CSRF" in data["error"]


def test_post_rejects_foreign_origin(client):
    status, _ = client.json("POST", "/api/report", {}, {"Origin": "http://evil.example"})
    assert status == 403


def test_post_requires_json_content_type(client):
    status, _ = client.json("POST", "/api/report", {}, {"Content-Type": "text/plain"})
    assert status == 415


def test_post_rejects_jsonp_media_type(client):
    status, data = client.json("POST", "/api/report", {}, {"Content-Type": "application/jsonp"})
    assert status == 415 and "application/json" in data["error"]


def test_post_rejects_negative_content_length(client):
    status, data = client.json("POST", "/api/report", {}, {"Content-Length": "-1"})
    assert status == 400 and "Content-Length" in data["error"]


def test_post_rejects_transfer_encoding(client):
    status, data = client.json("POST", "/api/report", {}, {"Transfer-Encoding": "chunked"})
    assert status == 400 and "Transfer-Encoding" in data["error"]


def test_post_rejects_non_http_origin(client):
    status, _ = client.json("POST", "/api/report", {}, {"Origin": "javascript://127.0.0.1"})
    assert status == 403


def test_unknown_routes(client):
    assert client.json("GET", "/api/nope")[0] == 404
    assert client.json("POST", "/api/nope")[0] == 404


# --- sesión local ------------------------------------------------------------------------


def test_every_route_requires_the_session(client):
    no_cookie = {"Cookie": ""}
    for path in ["/", "/report", "/static/app.js", "/api/pages/1", *GET_ROUTES]:
        res, raw = client.request("GET", path, headers=no_cookie)
        assert res.status == 401, path
        assert client.token.encode() not in raw, path
    for path in ["/api/export", *POST_ROUTES]:
        assert client.request("POST", path, {}, headers=no_cookie)[0].status == 401, path
    bad = {"Cookie": client.cookie[:-1] + "ñ".encode().decode("latin-1")}
    assert client.request("GET", "/", headers=bad)[0].status == 401


def test_login_sets_a_strict_cookie(client, server):
    path = "/" + server.app.login_path()
    res, _ = client.request("GET", path, headers={"Cookie": ""})
    assert res.status == 303 and res.getheader("Location") == "/"
    cookie = res.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert server.app.access_token not in cookie
    session = cookie.split(";")[0]
    assert client.request("GET", "/", headers={"Cookie": session})[0].status == 200
    for token in ("", "malo", "%C3%B1"):
        res, _ = client.request("GET", f"/login?token={token}", headers={"Cookie": ""})
        assert res.status == 403 and res.getheader("Set-Cookie") is None


def test_access_token_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TOR_OSINT_WEB_TOKEN", "corta")
    with pytest.raises(ValueError, match="TOR_OSINT_WEB_TOKEN"):
        make_server(Config(data_dir=tmp_path), port=0)
    monkeypatch.setenv("TOR_OSINT_WEB_TOKEN", "x" * 24)
    srv = make_server(Config(data_dir=tmp_path), port=0)
    assert srv.app.valid_token("x" * 24)
    srv.server_close()


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_requests_from_other_sites_are_rejected(client, site):
    """Incluye otra aplicación en localhost: para el navegador es "same-site"."""
    assert client.request("GET", "/api/summary", headers={"Sec-Fetch-Site": site})[0].status == 403


def test_get_never_generates_evidence(client, server):
    client.seed()
    assert client.request("GET", "/api/export?format=json")[0].status == 404
    assert not server.app.config.results_dir.exists()


def test_non_ascii_csrf_token_is_a_403(client):
    status, _ = client.json("POST", "/api/report", {}, {"X-CSRF-Token": "\xf1"})
    assert status == 403


def test_deeply_nested_json_is_a_400(client):
    conn = http.client.HTTPConnection("127.0.0.1", client.port, timeout=5)
    headers = {"Cookie": client.cookie, "X-CSRF-Token": client.token}
    headers["Content-Type"] = "application/json"
    conn.request("POST", "/api/report", b"[" * 60_000, headers)
    assert conn.getresponse().status == 400
    conn.close()


def test_stalled_client_is_disconnected(client, monkeypatch):
    monkeypatch.setattr(RequestHandler, "timeout", 0.2)
    with socket.create_connection(("127.0.0.1", client.port), timeout=5) as sock:
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x")  # nunca termina
        assert sock.recv(100) == b""


def test_frontend_only_calls_existing_endpoints():
    """La interfaz y la API no se pueden desincronizar sin que falle un test."""
    static = Path(__file__).parents[1] / "src" / "tor_osint" / "static"
    source = "".join(p.read_text("utf-8") for p in static.glob("*.js"))
    used = {u.rstrip("/") for u in re.findall(r"/api/[a-z-]+(?:/[a-z-]+)?", source)}
    known = {*GET_ROUTES, *POST_ROUTES, "/api/export"}
    assert used <= known, used - known


# --- funcionalidad ----------------------------------------------------------


def test_full_workflow(client):
    _, summary = client.json("GET", "/api/summary")
    assert summary["sources"] == 0 and summary["pages"] == 0
    client.seed()
    _, summary = client.json("GET", "/api/summary")
    assert summary["pages"] == 2 and summary["duplicates"] == 1 and summary["sources"] == 1

    _, pages = client.json("GET", "/api/pages?limit=1")
    assert pages["total"] == 2 and len(pages["items"]) == 1
    page_id = pages["items"][0]["id"]

    _, page = client.json("GET", f"/api/pages/{page_id}")
    assert "hunter22" not in json.dumps(page)  # credencial redactada
    # Dato crudo: es el frontend quien lo pinta siempre como texto.
    assert "<img src=x onerror=alert(1)>" in page["title"]
    assert {i["type"] for i in page["iocs"]} >= {"cve", "ipv4", "email"}
    assert client.json("GET", "/api/pages/999")[0] == 404

    _, res = client.json("GET", "/api/search?q=acme")
    assert len(res["items"]) == 2
    _, res = client.json("GET", "/api/regex?pattern=CVE-202%5B0-9%5D-%5B0-9%5D%2B")
    assert res["items"][0]["matches"] == ["CVE-2024-1234"]
    assert client.json("GET", "/api/regex?pattern=%28")[0] == 400
    assert client.json("GET", "/api/search")[0] == 400

    _, res = client.json("GET", "/api/iocs?type=hash")
    assert res["items"] == []
    _, res = client.json("GET", "/api/iocs?type=cve&min_pages=2&match=2024&since=2020-01-01")
    assert res["items"][0]["value"] == "CVE-2024-1234"
    assert client.json("GET", "/api/iocs?min_pages=3")[1]["items"] == []
    assert client.json("GET", "/api/iocs?type=bogus")[0] == 400
    assert client.json("GET", "/api/iocs?since=ayer")[0] == 400

    _, res = client.json("GET", "/api/related?value=cve-2024-1234")
    assert len({r["page_id"] for r in res["items"]}) == 2 and len(res["history"]) == 2

    _, res = client.json("GET", "/api/duplicates")
    assert len(res["items"]) == 1 and len(res["items"][0]["urls"]) == 2
    _, res = client.json("GET", "/api/timeline?kind=version")
    assert len(res["items"]) == 2
    assert client.json("GET", "/api/timeline?kind=x")[0] == 400


def test_source_management(client):
    status, data = client.json("POST", "/api/sources", {"provider": "crtsh", "locator": "a.com"})
    assert status == 200
    sid = data["id"]
    assert client.json("POST", "/api/sources", {"provider": "x", "locator": "a.com"})[0] == 400
    assert client.json("POST", "/api/sources", {"locator": 5})[0] == 400
    assert client.json("POST", "/api/sources/update", {"id": sid, "status": "paused"})[0] == 200
    assert client.json("POST", "/api/sources/update", {"id": "1", "status": "paused"})[0] == 400
    assert client.json("POST", "/api/collect", {"acknowledged": True})[0] == 400  # nada activo
    _, data = client.json("GET", "/api/sources")
    assert data["items"][0]["status"] == "paused"
    assert [p["id"] for p in data["providers"] if p["enabled"]] == ["crtsh"]
    assert client.json("POST", "/api/sources/delete", {"id": sid})[0] == 200
    _, data = client.json("GET", f"/api/sources/{sid}/history")
    assert len(data["items"]) == 3


def test_collect_runs_saved_queries(client, provider):
    client.json("POST", "/api/sources", {"provider": "crtsh", "locator": "example.com"})
    job = client.collect_and_wait()
    assert job["state"] == "done" and job["new"] == 1 and job["failed"] == []
    assert provider["calls"] == ["https://crt.sh/?q=example.com&output=json"]
    assert client.json("POST", "/api/collect", {"source_ids": "1"})[0] == 400
    assert client.json("POST", "/api/collect", {"source_ids": [99], "acknowledged": True})[0] == 400


def test_collect_requires_accepting_the_privacy_warning(client, provider):
    client.json("POST", "/api/sources", {"provider": "crtsh", "locator": "example.com"})
    for body in ({}, {"acknowledged": "true"}, {"acknowledged": 1}):
        status, data = client.json("POST", "/api/collect", body)
        assert status == 428 and "privacidad" in data["error"]
    assert provider["calls"] == []
    client.collect_and_wait()
    _, log = client.json("GET", "/api/audit?network=1")
    assert {e["action"] for e in log["items"]} == {"provider.query", "provider.result"}


def test_collect_is_refused_without_enabled_providers(tmp_path, provider):
    srv = start(Config(data_dir=tmp_path / "data"))
    try:
        offline = Client(srv)
        offline.json("POST", "/api/sources", {"provider": "crtsh", "locator": "example.com"})
        status, data = offline.json("POST", "/api/collect", {})
        assert status == 409 and "desactivadas" in data["error"]
        assert provider["calls"] == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_import_validation(client):
    sid = client.seed()
    assert client.upload(b"x", sid, filename="a.exe")[0] == 400
    assert client.upload(b"x", 99)[0] == 400
    bad = {"id": sid, "filename": "a.txt", "content": "***"}
    assert client.json("POST", "/api/import", bad)[0] == 400
    big = b"a" * 200_000  # por encima del límite general de 64 KiB, permitido solo aquí
    assert client.upload(big, sid, filename="a.txt")[0] == 200
    status, _ = client.json("POST", "/api/notes", {"body": "a" * 70_000})
    assert status == 413


def test_settings_show_effective_configuration(client):
    _, data = client.json("GET", "/api/settings")
    assert data["delay"] == 5 and data["max_queries"] == 25


def test_report_and_exports(client):
    assert client.request("GET", "/report")[0].status == 404
    client.seed()
    status, data = client.json("POST", "/api/report", {})
    assert status == 200 and data["url"] == "/report"
    res, raw = client.request("GET", "/report")
    assert res.status == 200 and b"Informe tor-osint" in raw
    assert res.getheader("Content-Security-Policy").startswith("default-src 'none'")
    assert b"<img src=x" not in raw

    res, raw = client.request("POST", "/api/export", {"format": "json"})
    assert "attachment" in res.getheader("Content-Disposition")
    assert len(json.loads(raw)["pages"]) == 2
    res, raw = client.request("POST", "/api/export", {"format": "csv", "table": "iocs"})
    assert res.getheader("Content-Type").startswith("text/csv") and b"normalized_value" in raw
    assert client.request("POST", "/api/export", {"format": "xml"})[0].status == 400


# --- investigación (fase F) -------------------------------------------------------------


def test_research_endpoints(client, server):
    _, data = client.json("POST", "/api/watch", {"kind": "term", "value": "acme", "label": "x"})
    assert data["id"] == 1
    assert client.json("POST", "/api/watch", {"kind": "term", "value": "acme"})[0] == 400
    assert client.json("POST", "/api/watch", {"kind": "nope", "value": "acme"})[0] == 400

    client.seed()

    _, summary = client.json("GET", "/api/summary")
    assert summary["open_alerts"] == 2 and summary["recent_changes"] == []

    _, alerts = client.json("GET", "/api/alerts")
    assert alerts["open"] == 2
    first = alerts["items"][0]["id"]
    assert client.json("POST", "/api/alerts/ack", {"ids": "1"})[0] == 400
    _, res = client.json("POST", "/api/alerts/ack", {"ids": [first]})
    assert res["acknowledged"] == 1
    _, alerts = client.json("GET", "/api/alerts?all=1")
    assert len(alerts["items"]) == 2 and alerts["open"] == 1

    _, hist = client.json("GET", "/api/pages/1/history")
    assert len(hist["items"]) == 1 and "ioc_count" in hist["items"][0]
    _, diff = client.json("GET", "/api/diff?page=1")
    assert diff["diff"] is None
    assert client.json("GET", "/api/diff?page=1&from=x&to=2")[0] == 400

    # notas y etiquetas en página e IOC
    assert (
        client.json("POST", "/api/notes", {"target_type": "page", "target": 1, "body": "Ojo"})[0]
        == 200
    )
    assert (
        client.json("POST", "/api/notes", {"target_type": "page", "target": 99, "body": "x"})[0]
        == 400
    )
    _, res = client.json(
        "POST", "/api/tags", {"target_type": "ioc", "target": "cve-2024-1234", "tag": "Prioridad"}
    )
    assert res["tag"] == "prioridad"
    _, page = client.json("GET", "/api/pages/1")
    assert page["notes"][0]["body"] == "Ojo" and page["tags"] == []
    _, rel = client.json("GET", "/api/related?value=cve-2024-1234")
    assert rel["type"] == "cve" and rel["tags"] == ["prioridad"] and rel["cvss"] is None
    _, ann = client.json("GET", "/api/annotations?target_type=ioc&target=CVE-2024-1234")
    assert ann["tags"] == ["prioridad"]
    _, tags = client.json("GET", "/api/tags")
    assert tags["items"] == [{"tag": "prioridad", "count": 1}]
    note_id = page["notes"][0]["id"]
    assert client.json("POST", "/api/notes/delete", {"id": note_id})[0] == 200
    assert (
        client.json(
            "POST",
            "/api/tags/delete",
            {"target_type": "ioc", "target": "CVE-2024-1234", "tag": "prioridad"},
        )[0]
        == 200
    )

    # búsqueda FTS con snippet y modo literal
    _, res = client.json("GET", "/api/search?q=acm")
    assert res["mode"] == "fts" and "\x02" in res["items"][0]["snippet"]
    _, res = client.json("GET", "/api/search?q=acme&mode=substring")
    assert res["mode"] == "substring" and len(res["items"]) == 2

    # grafo: el CVE y la IP aparecen en las dos páginas
    _, graph = client.json("GET", "/api/graph")
    ioc_nodes = {n["label"] for n in graph["nodes"] if n["kind"] == "ioc"}
    assert {"CVE-2024-1234", "8.8.8.8"} <= ioc_nodes
    assert len([n for n in graph["nodes"] if n["kind"] == "page"]) == 2
    assert all(len(e) == 2 for e in graph["edges"])
    assert client.json("GET", "/api/graph?type=bogus")[0] == 400

    _, near = client.json("GET", "/api/near-duplicates?distance=3")
    assert near["distance"] == 3

    _, watch = client.json("GET", "/api/watchlist")
    assert watch["items"][0]["alerts"] == 2
    assert client.json("POST", "/api/watch/scan", {})[0] == 200
    assert client.json("POST", "/api/watch/delete", {"id": 1})[0] == 200
    assert client.json("POST", "/api/watch/delete", {"id": True})[0] == 400

    _, audit = client.json("GET", "/api/audit")
    actions = {e["action"] for e in audit["items"]}
    assert {"source.run", "watch.add", "alerts.ack", "note.add", "tag.add"} <= actions


def test_stix_misp_export_and_verify(client):
    client.seed()
    res, raw = client.request("POST", "/api/export", {"format": "stix"})
    bundle = json.loads(raw)
    assert bundle["type"] == "bundle" and "results.stix.json" in res.getheader(
        "Content-Disposition"
    )
    res, raw = client.request("POST", "/api/export", {"format": "misp"})
    assert "Event" in json.loads(raw)
    status, data = client.json("POST", "/api/report", {})
    assert len(data["sha256"]) == 64
    status, data = client.json("POST", "/api/verify", {})
    assert status == 200 and data["passed"] and len(data["ok"]) == 3
    assert data["anchor_ok"] is None and len(data["head"]) == 64
    _, again = client.json("POST", "/api/verify", {"anchor": data["head"]})
    assert again["anchor_ok"] is True
    _, other = client.json("POST", "/api/verify", {"anchor": "0" * 63 + "1"})
    assert not other["passed"]


def test_frontend_modules_served(client):
    res, raw = client.request("GET", "/")
    assert b'type="module" src="/static/app.js"' in raw
    for name in (
        "app.js",
        "core.js",
        "sources.js",
        "status.js",
        "views.js",
        "research.js",
        "style.css",
    ):
        res, _ = client.request("GET", f"/static/{name}")
        assert res.status == 200, name


def test_frontend_never_injects_html():
    """Regresión de seguridad: el frontend solo pinta datos con textContent/createElement."""
    from importlib import resources

    static = resources.files("tor_osint").joinpath("static")
    forbidden = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    )
    for name in ("app.js", "core.js", "sources.js", "status.js", "views.js", "research.js"):
        code_lines = [
            line
            for line in static.joinpath(name).read_text("utf-8").splitlines()
            if not line.lstrip().startswith(("*", "/*", "//"))
        ]
        source = "\n".join(code_lines)
        for token in forbidden:
            assert token not in source, f"{name} usa {token}"


def test_container_bind_requires_double_opt_in(tmp_path, monkeypatch):
    config = Config(data_dir=tmp_path)
    monkeypatch.delenv("TOR_OSINT_CONTAINER", raising=False)
    with pytest.raises(ValueError, match="Docker"):
        make_server(config, port=0, container=True)
    monkeypatch.setenv("TOR_OSINT_CONTAINER", "1")
    srv = make_server(config, port=0, container=True)
    try:
        assert srv.server_address[0] == "0.0.0.0"
        # La validación de Host sigue limitada a loopback.
        assert srv.app.allowed_hosts == {
            f"127.0.0.1:{srv.server_address[1]}",
            f"localhost:{srv.server_address[1]}",
            f"[::1]:{srv.server_address[1]}",
        }
    finally:
        srv.server_close()


def test_public_port_is_allowed_in_host_header(tmp_path):
    srv = make_server(Config(data_dir=tmp_path), port=0, public_port=8799)
    try:
        assert "127.0.0.1:8799" in srv.app.allowed_hosts
        assert f"127.0.0.1:{srv.server_address[1]}" in srv.app.allowed_hosts
        assert "evil.example:8799" not in srv.app.allowed_hosts
    finally:
        srv.server_close()
    with pytest.raises(ValueError):
        make_server(Config(data_dir=tmp_path), port=0, public_port=70000)
