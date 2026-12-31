import os
import socketserver
import subprocess
import sys
import threading

import pytest
import requests

from conftest import make_onion
from tor_osint.config import ConfigError, TorConfig
from tor_osint.tor import TOR_CHECK_URL, TorClient, build_session, proxy_address
from torlab import FakeResponse, FakeSession

A = f"http://{make_onion('a')}.onion/"
B = f"http://{make_onion('b')}.onion/"


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def client(routes, **cfg):
    clock = FakeClock()
    session = FakeSession(routes)
    c = TorClient(TorConfig(**cfg), session=session, sleep=clock.sleep, clock=clock)
    return c, session, clock


def test_build_session_uses_tor_proxy_and_user_agent():
    s = build_session(*proxy_address(TorConfig(socks="127.0.0.1:9150")))
    assert s.proxies["http"] == s.proxies["https"] == "socks5h://127.0.0.1:9150"
    assert s.headers["User-Agent"].startswith("tor-osint/")
    assert s.trust_env is False


def test_fetch_ok_passes_timeout_and_disables_auto_redirects():
    c, session, _ = client({A: FakeResponse(body=b"<p>hola</p>")}, timeout=7)
    result = c.fetch(A)
    assert result.ok and result.content == b"<p>hola</p>" and result.status == 200
    _, kwargs = session.calls[0]
    assert kwargs["timeout"] == 7
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True


def test_fetch_rejects_non_onion_without_network():
    c, session, _ = client({})
    result = c.fetch("http://example.com/")
    assert not result.ok and session.calls == []


def test_fetch_truncates_to_max_bytes():
    c, _, _ = client({A: FakeResponse(body=b"x" * 5000)}, max_bytes=1024)
    result = c.fetch(A)
    assert result.truncated and len(result.content) == 1024


def test_fetch_rejects_binary_content_type():
    c, _, _ = client(
        {A: FakeResponse(body=b"MZ", headers={"Content-Type": "application/x-msdownload"})}
    )
    result = c.fetch(A)
    assert result.error and "Content-Type" in result.error
    assert result.content == b""


def test_follows_redirect_inside_the_same_service():
    c, _, _ = client(
        {
            A: FakeResponse(302, headers={"Location": "/inicio"}),
            A + "inicio": FakeResponse(body=b"ok"),
        }
    )
    result = c.fetch(A)
    assert result.ok and result.final_url == A + "inicio" and result.content == b"ok"


def test_rejects_redirect_to_an_unregistered_onion():
    """Solo se contacta con servicios que registró el investigador."""
    c, session, _ = client({A: FakeResponse(302, headers={"Location": B})})
    assert "otro servicio" in c.fetch(A).error
    assert len(session.calls) == 1


def test_rejects_redirect_to_clearnet():
    c, session, _ = client({A: FakeResponse(302, headers={"Location": "https://example.com/"})})
    result = c.fetch(A)
    assert result.error and "otro servicio" in result.error
    assert len(session.calls) == 1


def test_detects_redirect_loop():
    routes = {
        A: FakeResponse(302, headers={"Location": "/b"}),
        A + "b": FakeResponse(302, headers={"Location": "/"}),
    }
    c, _, _ = client(routes)
    assert "bucle" in c.fetch(A).error


def test_redirect_limit():
    hops = [f"{A}{i}" for i in range(4)]
    routes = {hops[i]: FakeResponse(302, headers={"Location": hops[i + 1]}) for i in range(3)}
    c, _, _ = client(routes, max_redirects=1)
    assert "demasiadas redirecciones" in c.fetch(hops[0]).error


def test_connection_error_is_controlled():
    c, _, _ = client({A: requests.ConnectTimeout("timeout")})
    result = c.fetch(A)
    assert not result.ok and "ConnectTimeout" in result.error


def test_rate_limiting_between_requests_including_failures():
    c, _, clock = client({A: requests.ConnectionError("x"), B: FakeResponse(body=b"ok")}, delay=2.0)
    c.fetch(A)
    c.fetch(B)
    assert clock.sleeps == [2.0]


def test_tor_check_ok():
    c, _, _ = client({TOR_CHECK_URL: FakeResponse(json_data={"IsTor": True, "IP": "203.0.113.9"})})
    status = c.check_tor()
    assert status.is_tor and status.error is None


def test_tor_check_not_tor_and_errors():
    c, _, _ = client({TOR_CHECK_URL: FakeResponse(json_data={"IsTor": False})})
    assert c.check_tor().is_tor is False
    c, _, _ = client({})
    status = c.check_tor()
    assert not status.is_tor and status.error == "ConnectionError"


def test_tor_check_closes_response():
    response = FakeResponse(json_data={"IsTor": True, "IP": "203.0.113.9"})
    c, _, _ = client({TOR_CHECK_URL: response})
    assert c.check_tor().is_tor is True
    assert response.closed


def test_tor_check_rejects_malformed_payloads():
    for payload in ([], {"IsTor": "true", "IP": "203.0.113.9"}, {"IsTor": True, "IP": 42}):
        c, _, _ = client({TOR_CHECK_URL: FakeResponse(json_data=payload)})
        status = c.check_tor()
        assert status.is_tor is False
        assert status.error == "InvalidResponse"


@pytest.mark.parametrize("socks", ["8.8.8.8:9050", "sin-puerto", "127.0.0.1:99999"])
def test_proxy_must_be_local(socks):
    with pytest.raises(ConfigError):
        proxy_address(TorConfig(socks=socks))
    assert proxy_address(TorConfig(socks="[::1]:9050")) == ("::1", 9050)


class SocksStub(socketserver.StreamRequestHandler):
    """SOCKS5 mínimo: exige que el nombre .onion llegue sin resolver y responde una página."""

    def handle(self):
        _, count = self.rfile.read(2)
        self.rfile.read(count)
        self.wfile.write(b"\x05\x00")
        _, _, _, address_type = self.rfile.read(4)
        assert address_type == 3  # nombre de dominio: DNS remoto (socks5h)
        host = self.rfile.read(self.rfile.read(1)[0]).decode()
        self.rfile.read(2)
        self.server.hosts.append(host)
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        while self.rfile.readline().strip():
            pass
        body = b"<title>Lab</title><p>CVE-2024-1234</p>"
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )


def test_installed_crawl_goes_through_socks_with_the_guard_active(tmp_path):
    """Comando real, barrera de proceso activa y transporte SOCKS real en loopback."""
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksStub)
    server.hosts = []
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    try:
        port = server.server_address[1]
        command = [sys.executable, "-m", "tor_osint", "--data-dir", str(tmp_path / "d")]
        command += ["crawl", "--url", A, "--socks", f"127.0.0.1:{port}"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "nueva, 1 IOCs" in result.stdout
        assert server.hosts == [f"{make_onion('a')}.onion"]
    finally:
        server.shutdown()
        server.server_close()


def test_tor_failure_never_falls_back_to_a_direct_connection(tmp_path):
    """Con Tor caído, el único destino que intenta el proceso es el proxy local."""
    code = (
        "import socket, sys\n"
        "seen = []\n"
        "def hook(event, args):\n"
        "    if event in ('socket.connect', 'socket.sendto'):\n"
        "        seen.append(args[1][:2])\n"
        "    elif event == 'socket.getaddrinfo':\n"
        "        seen.append(('dns', args[0]))\n"
        "sys.addaudithook(hook)\n"
        "from tor_osint import cli\n"
        "try:\n"
        "    cli.run()\n"
        "except SystemExit as exc:\n"
        "    print('SALIDA', exc.code, sorted(set(seen)))\n"
    )
    with socketserver.TCPServer(("127.0.0.1", 0), None) as free:
        port = free.server_address[1]  # queda cerrado al salir del bloque
    env = {**os.environ, "NO_PROXY": "*", "no_proxy": "*", "HTTP_PROXY": "http://127.0.0.1:1"}
    command = [sys.executable, "-c", code, "--data-dir", str(tmp_path / "d")]
    command += ["crawl", "--url", A, "--socks", f"127.0.0.1:{port}"]
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=60, env=env, check=False
    )
    assert "no se intenta una conexión directa" in result.stdout, result.stderr
    destinations = result.stdout.split("SALIDA 1 ")[1]
    assert ".onion" not in destinations
    assert eval(destinations) == [("127.0.0.1", port), ("dns", "127.0.0.1")]  # noqa: S307
