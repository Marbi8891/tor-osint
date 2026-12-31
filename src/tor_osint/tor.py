"""Cliente HTTP sobre Tor (SOCKS5h) para fuentes onion registradas por el investigador.

Contacta con la propia fuente: por eso está desactivado salvo que se habilite el origen
``tor`` o se use ``crawl``. No descubre servicios, no sigue enlaces y solo admite
redirecciones dentro del mismo servicio onion.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import requests

from . import network_guard
from .config import USER_AGENT, ConfigError, TorConfig, parse_socks
from .sources import is_valid_onion_url, onion_host_label

log = logging.getLogger(__name__)

TOR_CHECK_URL = "https://check.torproject.org/api/ip"
ALLOWED_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
REDIRECT_CODES = (301, 302, 303, 307, 308)


@dataclass
class FetchResult:
    """Resultado de una descarga. ``content`` son bytes no confiables."""

    url: str
    final_url: str
    status: int | None = None
    content_type: str = ""
    encoding: str | None = None
    content: bytes = b""
    truncated: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Hay respuesta HTTP y no hubo error de transporte/política."""
        return self.error is None and self.status is not None


@dataclass(frozen=True)
class TorStatus:
    """Resultado de ``tor-check``."""

    is_tor: bool
    ip: str | None = None
    error: str | None = None


def proxy_address(config: TorConfig) -> tuple[str, int]:
    """IP del proxy SOCKS. Tiene que ser local: un proxy ajeno vería todo el tráfico."""
    host, port = parse_socks(config.socks)
    host = host.strip("[]")
    try:
        address = str(ipaddress.ip_address(host))
    except ValueError:  # nombre, p. ej. el servicio "tor" de Docker Compose
        with network_guard.allow(host):
            address = str(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0])
    if ipaddress.ip_address(address).is_global:
        raise ConfigError("TOR_SOCKS debe apuntar a un proxy local, no a una dirección pública")
    return address, port


def build_session(address: str, port: int) -> requests.Session:
    """Crea una sesión requests enrutada por Tor con el User-Agent de la herramienta."""
    proxy = f"socks5h://{f'[{address}]' if ':' in address else address}:{port}"
    session = requests.Session()
    session.proxies.update({"http": proxy, "https": proxy})
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,text/plain;q=0.9"})
    session.trust_env = False  # ignora HTTP(S)_PROXY del entorno: todo va por Tor
    session.max_redirects = 0
    return session


def _same_service(origin: str, target: str) -> bool:
    """La redirección se queda en el servicio onion que registró el investigador."""
    return is_valid_onion_url(target) and onion_host_label(
        urlsplit(target).hostname or ""
    ) == onion_host_label(urlsplit(origin).hostname or "")


class TorClient:
    """Cliente con timeout, límite de tamaño, rate limiting y redirecciones controladas.

    Las redirecciones se siguen manualmente: solo dentro del mismo servicio onion,
    con un máximo configurable y detección de bucles.
    """

    def __init__(
        self,
        config: TorConfig,
        session: requests.Session | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._proxy, port = proxy_address(config)
        self.session = session or build_session(self._proxy, port)
        self._sleep = sleep
        self._clock = clock
        self._last_request: float | None = None

    def _throttle(self) -> None:
        """Garantiza al menos ``config.delay`` segundos entre peticiones."""
        if self._last_request is not None:
            wait = self.config.delay - (self._clock() - self._last_request)
            if wait > 0:
                self._sleep(wait)
        self._last_request = self._clock()

    def fetch(self, url: str) -> FetchResult:
        """Descarga ``url`` (debe ser .onion válida) aplicando todos los límites."""
        result = FetchResult(url=url, final_url=url)
        if not is_valid_onion_url(url):
            result.error = "URL rechazada: no es una URL .onion válida"
            return result

        current = url
        seen: set[str] = set()
        for _ in range(self.config.max_redirects + 1):
            if current in seen:
                result.error = f"bucle de redirección detectado en {current}"
                return result
            seen.add(current)
            self._throttle()
            try:
                with network_guard.allow(self._proxy):
                    response = self.session.get(
                        current, timeout=self.config.timeout, allow_redirects=False, stream=True
                    )
            except requests.RequestException as exc:
                log.error("Error de conexión con %s: %s", current, type(exc).__name__)
                log.debug("Detalle: %s", exc)
                result.error = (
                    f"error de conexión por Tor: {type(exc).__name__} "
                    "(no se intenta una conexión directa)"
                )
                return result

            with response:
                result.final_url = current
                result.status = response.status_code
                if response.status_code in REDIRECT_CODES:
                    location = response.headers.get("Location", "")
                    target = urljoin(current, location)
                    if not location or not _same_service(url, target):
                        result.error = f"redirección rechazada (otro servicio): {target[:200]}"
                        return result
                    log.info("Redirección %s -> %s", current, target)
                    current = target
                    continue
                self._read_body(response, result)
                return result

        result.error = f"demasiadas redirecciones (máx. {self.config.max_redirects})"
        return result

    def _read_body(self, response: requests.Response, result: FetchResult) -> None:
        """Lee el cuerpo hasta ``max_bytes`` si el Content-Type es textual."""
        content_type = response.headers.get("Content-Type", "")
        mime = content_type.split(";")[0].strip().lower()
        result.content_type = mime
        if mime and mime not in ALLOWED_CONTENT_TYPES:
            result.error = f"Content-Type no soportado: {mime[:100]}"
            return
        # Solo usamos el charset si el servidor lo declara; si no, el parser lo detecta.
        result.encoding = response.encoding if "charset=" in content_type.lower() else None

        buffer = bytearray()
        try:
            for chunk in response.iter_content(chunk_size=16_384):
                buffer.extend(chunk)
                if len(buffer) > self.config.max_bytes:
                    result.truncated = True
                    log.warning(
                        "Respuesta truncada a %d bytes: %s", self.config.max_bytes, result.final_url
                    )
                    break
        except requests.RequestException as exc:
            log.error("Error leyendo %s: %s", result.final_url, type(exc).__name__)
            result.error = f"error de lectura: {type(exc).__name__}"
        result.content = bytes(buffer[: self.config.max_bytes])

    def check_tor(self) -> TorStatus:
        """Consulta el endpoint oficial de The Tor Project para verificar el circuito."""
        self._throttle()
        try:
            with network_guard.allow(self._proxy):
                response = self.session.get(
                    TOR_CHECK_URL, timeout=self.config.timeout, allow_redirects=False
                )
            with response:
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    return TorStatus(is_tor=False, error="InvalidResponse")
                is_tor = data.get("IsTor")
                ip = data.get("IP")
                if not isinstance(is_tor, bool) or (ip is not None and not isinstance(ip, str)):
                    return TorStatus(is_tor=False, error="InvalidResponse")
                return TorStatus(is_tor=is_tor, ip=ip)
        except (requests.RequestException, ValueError) as exc:
            log.debug("tor-check: %s", exc)
            return TorStatus(is_tor=False, error=type(exc).__name__)
