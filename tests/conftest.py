"""Utilidades comunes. La suite bloquea cualquier conexión que no sea a loopback."""

from __future__ import annotations

import base64
import hashlib
import json
import socket

import pytest

from tor_osint import provider_client
from tor_osint.config import Config
from tor_osint.database import connect
from tor_osint.provider_client import ProviderClient


@pytest.fixture(autouse=True)
def no_external_network(monkeypatch):
    """Los tests no pueden depender de la red: un fallo aquí es un error del test."""
    real_connect = socket.socket.connect

    def guarded(self, address):
        if self.family != getattr(socket, "AF_UNIX", None) and address[0] not in (
            "127.0.0.1",
            "::1",
        ):
            raise AssertionError(f"conexión externa en un test: {address}")
        return real_connect(self, address)

    real_getaddrinfo = socket.getaddrinfo

    def no_dns(host, *args, **kwargs):
        if host in ("127.0.0.1", "::1"):
            return real_getaddrinfo(host, *args, **kwargs)
        raise AssertionError(f"consulta DNS en un test: {host}")

    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(provider_client.socket, "getaddrinfo", no_dns)


# Servicio onion oficial de The Tor Project (checksum v3 válido). Solo se usa como texto.
TORPROJECT_ONION = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid"


def make_onion(seed: str) -> str:
    """Genera una dirección onion v3 sintácticamente válida (checksum correcto)."""
    pubkey = hashlib.sha256(seed.encode()).digest()
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return base64.b32encode(pubkey + checksum + version).decode().lower()


CRTSH = [
    {
        "issuer_name": "C=US, O=Lab CA, CN=R1",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
        "serial_number": "0a1b",
    }
]


@pytest.fixture
def provider(monkeypatch):
    """Sustituye solo el transporte: política, auditoría y proceso son los reales."""
    state = {"calls": [], "data": {"crt.sh": CRTSH}}

    def fake_get(self, host, url, timeout, indicator):
        state["calls"].append(url)
        data = state["data"].get(host)
        if isinstance(data, Exception):
            raise data
        return 200, json.dumps(data).encode()

    monkeypatch.setattr(ProviderClient, "_get", fake_get)
    monkeypatch.setattr(ProviderClient, "_throttle", lambda self, provider: None)
    return state


@pytest.fixture
def config(tmp_path) -> Config:
    return Config(data_dir=tmp_path / "data", results_dir=tmp_path / "results")


@pytest.fixture
def conn():
    connection = connect(":memory:")
    yield connection
    connection.close()
