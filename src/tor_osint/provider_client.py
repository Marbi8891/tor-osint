"""Único módulo que abre conexiones salientes: cliente HTTPS para los proveedores registrados.

Usa ``http.client`` a propósito: no sigue redirecciones, no lee proxies del entorno, ni
``.netrc``, ni cookies. Resuelve el DNS una sola vez, exige que todas las IPs sean públicas y
conecta con la IP ya validada (sin segunda resolución, que permitiría DNS rebinding).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from . import network_guard
from .config import USER_AGENT, Config
from .database import audit
from .passive_policy import (
    PROVIDERS,
    PassivePolicyError,
    build_provider_request,
    query_indicator,
    validate_address,
    validate_provider_request,
    validate_redirect,
)

log = logging.getLogger(__name__)

HTTPS_PORT = 443
# Todo lo que se envía además de la URL y de lo que añade la propia conexión (Host, TLS).
REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/json, application/rdap+json",
    "Accept-Encoding": "identity",
    "Connection": "close",
}


class ProviderError(RuntimeError):
    """El proveedor no respondió con datos utilizables."""


@dataclass(frozen=True)
class ProviderResponse:
    """Respuesta JSON validada de un proveedor."""

    provider: str
    indicator: str
    url: str
    status: int
    body: bytes
    data: Any

    @property
    def sha256(self) -> str:
        """Huella de los bytes recibidos."""
        return hashlib.sha256(self.body).hexdigest()


def _resolve(host: str) -> list[str]:
    """Resuelve ``host`` y rechaza el conjunto entero si alguna IP no es pública."""
    with network_guard.allow(host):
        infos = socket.getaddrinfo(host, HTTPS_PORT, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses:
        raise ProviderError("el proveedor no tiene direcciones")
    return [validate_address(address) for address in addresses]


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _PinnedConnection(http.client.HTTPSConnection):
    """Conecta con IPs ya validadas, manteniendo el nombre en SNI y en el certificado."""

    def __init__(self, host: str, addresses: list[str], timeout: float) -> None:
        self._tls = _tls_context()
        super().__init__(host, HTTPS_PORT, timeout=timeout, context=self._tls)
        self._addresses = addresses

    def connect(self) -> None:
        error: OSError | None = None
        for address in self._addresses:
            try:
                with network_guard.allow(address):
                    raw = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET)
                    try:
                        raw.settimeout(self.timeout)
                        raw.connect((address, HTTPS_PORT))
                        self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
                    except BaseException:
                        raw.close()
                        raise
                return
            except OSError as exc:
                error = exc
        raise error or OSError("sin direcciones")


class ProviderClient:
    """Consulta proveedores registrados y habilitados, con auditoría y rate limiting."""

    def __init__(
        self,
        config: Config,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._sleep = sleep
        self._clock = clock
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def query(self, conn: sqlite3.Connection, provider: str, value: str) -> ProviderResponse:
        """Envía **solo** el indicador a ``provider``.

        La consulta se anota en ``audit_log`` antes de abrir la conexión: si no se puede
        auditar, no se envía.
        """
        try:
            if provider not in self.config.providers:
                raise PassivePolicyError(
                    f"proveedor no habilitado: {provider[:40]}. Las consultas externas están "
                    "desactivadas salvo que las habilites (TOR_OSINT_PROVIDERS o --providers)"
                )
            indicator = query_indicator(provider, value)
            request = build_provider_request(provider, indicator, self.config.timeout)
            host = validate_provider_request(request, indicator)
        except PassivePolicyError as exc:
            audit(conn, "provider.rejected", provider=provider[:40], reason=str(exc))
            raise
        with self._lock:
            self._throttle(provider)
            audit(conn, "provider.query", provider=provider, indicator=indicator, host=host)
            try:
                status, body = self._get(host, request.url, request.timeout, indicator)
                data = _parse_json(body)
            except (ProviderError, PassivePolicyError, OSError, http.client.HTTPException) as exc:
                reason = str(exc) if isinstance(exc, (ProviderError, PassivePolicyError)) else ""
                if isinstance(exc, socket.gaierror):
                    reason = "no se pudo resolver el nombre del proveedor (sin red o sin DNS)"
                reason = reason or f"error de conexión: {type(exc).__name__}"
                log.debug("%s: %s", provider, exc)
                audit(conn, "provider.error", provider=provider, indicator=indicator, reason=reason)
                if isinstance(exc, PassivePolicyError):
                    raise
                raise ProviderError(reason) from exc
        response = ProviderResponse(provider, indicator, request.url, status, body, data)
        audit(
            conn,
            "provider.result",
            provider=provider,
            indicator=indicator,
            status=status,
            bytes=len(body),
            sha256=response.sha256,
        )
        return response

    def _throttle(self, provider: str) -> None:
        """Respeta la pausa de cada proveedor por separado."""
        if provider in self._last:
            delay = max(self.config.delay, PROVIDERS[provider].min_delay)
            wait = delay - (self._clock() - self._last[provider])
            if wait > 0:
                self._sleep(wait)
        self._last[provider] = self._clock()

    def _get(self, host: str, url: str, timeout: float, indicator: str) -> tuple[int, bytes]:
        deadline = self._clock() + timeout
        parts = urlsplit(url)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        connection = _PinnedConnection(host, _resolve(host), timeout)
        try:
            connection.request("GET", path, headers=REQUEST_HEADERS)
            response = connection.getresponse()
            if 300 <= response.status < 400:
                validate_redirect(response.getheader("Location", ""), indicator)
            if response.status != 200:
                raise ProviderError(f"el proveedor respondió HTTP {response.status}")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ProviderError("respuesta comprimida no solicitada")
            mime = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
            if mime != "application/json" and not (
                mime.startswith("application/") and mime.endswith("+json")
            ):
                raise ProviderError(f"Content-Type inesperado: {mime[:60] or 'ausente'}")
            return response.status, self._read(response, deadline)
        finally:
            connection.close()

    def _read(self, response: http.client.HTTPResponse, deadline: float) -> bytes:
        """Lee el cuerpo con límite de tamaño y de tiempo total (no solo por lectura)."""
        body = bytearray()
        while chunk := response.read1(65_536):
            body.extend(chunk)
            if len(body) > self.config.max_bytes:
                raise ProviderError(f"respuesta mayor de {self.config.max_bytes} bytes")
            if self._clock() > deadline:
                raise ProviderError("tiempo máximo de respuesta superado")
        if response.length:
            raise ProviderError("respuesta incompleta")
        return bytes(body)


def _parse_json(body: bytes) -> Any:
    if not body.strip():
        raise ProviderError("respuesta vacía")
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise ProviderError("el proveedor no devolvió JSON válido") from exc
