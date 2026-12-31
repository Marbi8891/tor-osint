"""Cliente de proveedores contra un servidor TLS real en loopback (sin red externa)."""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import CRTSH
from tor_osint import provider_client
from tor_osint.config import USER_AGENT, Config
from tor_osint.database import audit_entries
from tor_osint.passive_policy import PassivePolicyError
from tor_osint.provider_client import ProviderClient, ProviderError

ENABLED = Config(providers=frozenset({"crtsh"}))
JSON = {"Content-Type": "application/json"}


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("requiere openssl para generar el certificado de prueba")
    base = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=crt.sh", "-addext", "subjectAltName=DNS:crt.sh",
         "-keyout", base / "key.pem", "-out", base / "cert.pem"],
        check=True, capture_output=True,
    )  # fmt: skip
    return base


@pytest.fixture
def lab(certificate, monkeypatch):
    """Servidor TLS que responde lo que diga ``lab['reply']`` y registra las peticiones."""
    state = {"reply": (200, JSON, json.dumps(CRTSH).encode()), "requests": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["requests"].append((self.path, dict(self.headers)))
            status, headers, body = state["reply"]
            self.send_response(status)
            for key, value in {"Content-Length": str(len(body)), **headers}.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate / "cert.pem", certificate / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()

    trusted = ssl.create_default_context(cafile=str(certificate / "cert.pem"))
    monkeypatch.setattr(provider_client, "HTTPS_PORT", server.server_address[1])
    monkeypatch.setattr(provider_client, "_tls_context", lambda: trusted)
    monkeypatch.setattr(provider_client, "_resolve", lambda host: ["127.0.0.1"])
    yield state
    server.shutdown()
    server.server_close()


def client(config=ENABLED):
    return ProviderClient(config, sleep=lambda s: None)


def test_query_sends_only_the_indicator(conn, lab, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")  # se ignora
    response = client().query(conn, "crtsh", "Example.com")
    assert response.data == CRTSH and len(response.sha256) == 64
    ((path, headers),) = lab["requests"]
    assert path == "/?q=example.com&output=json"
    assert headers["Host"].split(":")[0] == "crt.sh"
    assert set(headers) == {"Host", "User-Agent", "Accept", "Accept-Encoding", "Connection"}
    assert headers["User-Agent"] == USER_AGENT and "http" not in USER_AGENT  # no identifica
    actions = [e["action"] for e in audit_entries(conn)]
    assert actions == ["provider.result", "provider.query"]


def test_disabled_provider_never_connects(conn, lab):
    with pytest.raises(PassivePolicyError, match="no habilitado"):
        client(Config()).query(conn, "crtsh", "example.com")
    assert lab["requests"] == []
    assert audit_entries(conn)[0]["action"] == "provider.rejected"


def test_query_is_not_sent_if_it_cannot_be_audited(conn, lab):
    conn.execute("DROP TABLE audit_log")
    with pytest.raises(Exception, match="audit_log"):
        client().query(conn, "crtsh", "example.com")
    assert lab["requests"] == []


@pytest.mark.parametrize("target", ["https://crt.sh/x", "http://example.com/", "//evil.example/"])
def test_redirects_are_never_followed(conn, lab, target):
    lab["reply"] = (302, {"Location": target}, b"")
    with pytest.raises(PassivePolicyError, match="redirecciones"):
        client().query(conn, "crtsh", "example.com")
    assert len(lab["requests"]) == 1


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ((500, JSON, b"{}"), "HTTP 500"),
        ((404, JSON, b"{}"), "HTTP 404"),
        ((200, {"Content-Type": "text/html"}, b"<p>"), "Content-Type"),
        ((200, {}, b"[]"), "Content-Type"),
        ((200, {**JSON, "Content-Encoding": "gzip"}, b"x"), "comprimida"),
        ((200, JSON, b"{roto"), "JSON"),
        ((200, JSON, b"[" * 200_000), "JSON"),
        ((200, JSON, b""), "vacía"),
        ((200, {**JSON, "Content-Length": "900"}, b"[]"), "incompleta"),
    ],
)
def test_bad_responses_are_errors(conn, lab, reply, message):
    lab["reply"] = reply
    config = ENABLED.with_overrides(timeout=2.0)
    with pytest.raises(ProviderError, match=message):
        client(config).query(conn, "crtsh", "example.com")
    assert audit_entries(conn)[0]["action"] == "provider.error"


def test_response_size_is_limited(conn, lab):
    lab["reply"] = (200, JSON, b"[" + b" " * 5000 + b"]")
    with pytest.raises(ProviderError, match="mayor"):
        client(ENABLED.with_overrides(max_bytes=1024)).query(conn, "crtsh", "example.com")


def test_certificate_must_match_provider(conn, lab, monkeypatch):
    """Aunque el DNS apunte a otro servidor, sin certificado válido no hay datos."""
    monkeypatch.setattr(provider_client, "_tls_context", ssl.create_default_context)
    with pytest.raises(ProviderError, match="SSLCertVerificationError"):
        client().query(conn, "crtsh", "example.com")
    assert lab["requests"] == []


@pytest.mark.parametrize("addresses", [["127.0.0.1"], ["10.0.0.5"], ["8.8.8.8", "192.168.1.1"]])
def test_dns_pointing_inside_the_network_is_blocked(conn, monkeypatch, addresses):
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443)) for a in addresses]
    monkeypatch.setattr(provider_client.socket, "getaddrinfo", lambda *a, **k: infos)
    with pytest.raises(PassivePolicyError, match="no pública"):
        client().query(conn, "crtsh", "example.com")
    assert audit_entries(conn)[0]["action"] == "provider.error"


def test_rate_limit_between_queries(conn, lab):
    waits: list[float] = []
    now = [100.0]
    limited = ProviderClient(ENABLED, sleep=waits.append, clock=lambda: now[0])
    limited.query(conn, "crtsh", "example.com")
    now[0] += 1
    limited.query(conn, "crtsh", "example.org")
    assert waits == [12.0]  # crt.sh admite 5 consultas por minuto
