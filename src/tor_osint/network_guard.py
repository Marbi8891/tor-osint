"""Barrera de salida del proceso: ninguna conexión ni consulta DNS fuera de ``ProviderClient``.

Usa los eventos de auditoría del intérprete (``sys.addaudithook``), así que cubre también a
las dependencias. No es un cortafuegos: una extensión nativa que llame directamente al
sistema operativo no genera eventos. En Docker lo complementan las redes sin salida.
"""

from __future__ import annotations

import socket
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from .passive_policy import PassivePolicyError

_DNS_EVENTS = frozenset(
    {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"}
)
_SEND_EVENTS = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})
_allowed = threading.local()
_installed = False


@contextmanager
def allow(destination: str) -> Iterator[None]:
    """Autoriza ``destination`` (host para DNS, IP para conectar) solo en este hilo y bloque."""
    previous = getattr(_allowed, "destination", None)
    _allowed.destination = destination
    try:
        yield
    finally:
        _allowed.destination = previous


def _hook(event: str, args: tuple) -> None:
    if event in _DNS_EVENTS:
        destination = args[0]
    elif event in _SEND_EVENTS:
        sock, address = args[0], args[1]
        if address is None or sock.family == getattr(socket, "AF_UNIX", None):
            return
        destination = address[0] if isinstance(address, tuple) else address
    else:
        return
    if isinstance(destination, bytes):
        destination = destination.decode("ascii", "replace")
    if destination is None or destination != getattr(_allowed, "destination", None):
        raise PassivePolicyError(f"conexión de red no autorizada bloqueada ({event})")


def install() -> None:
    """Activa la barrera para todo el proceso. Es irreversible a propósito."""
    global _installed
    if not _installed:
        sys.addaudithook(_hook)
        _installed = True
