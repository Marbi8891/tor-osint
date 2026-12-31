"""La garantía pasiva es estructural: solo dos módulos pueden abrir conexiones."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).parents[1] / "src" / "tor_osint"
NETWORK_MODULES = {
    "socket", "ssl", "http.client", "urllib.request", "ftplib", "smtplib", "telnetlib", "imaplib",
    "poplib", "xmlrpc", "asyncio", "requests", "httpx", "aiohttp", "urllib3", "socks", "stem",
    "subprocess", "ctypes", "multiprocessing",
}  # fmt: skip
# web.py necesita socket.AF_INET6 y network_guard los nombres de familia; ninguno conecta.
ALLOWED = {
    "provider_client.py": {"socket", "ssl", "http.client"},
    "tor.py": {"socket", "requests"},
    "network_guard.py": {"socket"},
    "web.py": {"socket"},
}


def _imports(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text("utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names |= {node.module} | {f"{node.module}.{a.name}" for a in node.names}
    return names


def test_only_the_two_clients_import_network_modules():
    for path in SRC.glob("*.py"):
        found = _imports(path) & NETWORK_MODULES
        assert found <= ALLOWED.get(path.name, set()), f"{path.name} importa {found}"


def test_only_the_two_clients_open_sockets():
    for path in SRC.glob("*.py"):
        if path.name in ("provider_client.py", "tor.py"):
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                dotted = f"{node.value.id}.{node.attr}"
                assert dotted not in {
                    "socket.socket", "socket.create_connection", "socket.getaddrinfo",
                    "os.system", "os.popen",
                }, f"{path.name}: {dotted}"  # fmt: skip


def test_only_the_collection_pipeline_uses_the_tor_client():
    """El resto de módulos no puede visitar un servicio onion por su cuenta."""
    users = {p.name for p in SRC.glob("*.py") if ".tor import" in "\n" + p.read_text("utf-8")}
    assert users == {"collect.py", "cli_sources.py"}


def run_isolated(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=False
    )


@pytest.mark.parametrize(
    "action",
    [
        "socket.create_connection(('127.0.0.1', 9))",
        "socket.getaddrinfo('example.com', 443)",
        "socket.gethostbyname('example.com')",
        "socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 53))",
        "urllib.request.urlopen('http://127.0.0.1:9/')",
        "http.client.HTTPConnection('127.0.0.1', 9).connect()",
    ],
)
def test_process_guard_blocks_everything_else(action):
    result = run_isolated(
        "import socket, http.client, urllib.request\n"
        "from tor_osint import network_guard\n"
        "network_guard.install()\n"
        f"{action}\n"
    )
    assert result.returncode != 0
    assert "conexión de red no autorizada bloqueada" in result.stderr


def test_process_guard_allows_only_the_named_destination():
    result = run_isolated(
        "import socket\n"
        "from tor_osint import network_guard\n"
        "network_guard.install()\n"
        "srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen()\n"
        "with network_guard.allow('127.0.0.1'):\n"
        "    socket.create_connection(srv.getsockname()).close()\n"
        "print('ok')\n"
        "try:\n"
        "    socket.create_connection(srv.getsockname())\n"
        "except ValueError:\n"
        "    print('bloqueado')\n"
    )
    assert result.stdout.split() == ["ok", "bloqueado"], result.stderr


def test_installed_entry_point_activates_the_guard(tmp_path):
    """El comando real bloquea la red y crea la base de datos con permisos privados."""
    code = (
        "import socket, sys\n"
        "from tor_osint import cli\n"
        f"sys.argv = ['tor-osint', '--data-dir', {str(tmp_path / 'd')!r}, 'sources']\n"
        "try:\n"
        "    cli.run()\n"
        "except SystemExit as exc:\n"
        "    assert exc.code == 0\n"
        "socket.getaddrinfo('example.com', 443)\n"
    )
    result = run_isolated(code)
    assert "Fuentes: 0" in result.stdout
    assert "conexión de red no autorizada bloqueada" in result.stderr
    if sys.platform != "win32":
        assert (tmp_path / "d" / "results.db").stat().st_mode & 0o077 == 0
