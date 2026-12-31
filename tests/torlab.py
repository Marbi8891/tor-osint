"""Sesión HTTP falsa para el cliente Tor (sin red)."""

from __future__ import annotations

from collections.abc import Iterator

import requests


class FakeResponse:
    """Respuesta mínima compatible con lo que usa ``TorClient``."""

    def __init__(
        self,
        status: int = 200,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        json_data: object = None,
    ) -> None:
        self.status_code = status
        self._body = body
        self.headers = (
            headers if headers is not None else {"Content-Type": "text/html; charset=utf-8"}
        )
        self._json = json_data
        self.closed = False
        ct = self.headers.get("Content-Type", "")
        self.encoding = ct.split("charset=")[1] if "charset=" in ct else None

    def iter_content(self, chunk_size: int = 1) -> Iterator[bytes]:
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def json(self) -> object:
        return self._json

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.closed = True


class FakeSession:
    """Devuelve respuestas predefinidas por URL y registra las peticiones."""

    def __init__(self, routes: dict[str, FakeResponse | Exception]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, dict[str, object]]] = []

    def get(self, url: str, **kwargs: object) -> FakeResponse:
        self.calls.append((url, kwargs))
        route = self.routes.get(url)
        if route is None:
            raise requests.ConnectionError(f"sin ruta para {url}")
        if isinstance(route, Exception):
            raise route
        return route
