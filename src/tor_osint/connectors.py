"""Convierte la respuesta JSON de cada proveedor en texto estable y ordenado.

Sin red: solo transforma datos ya recibidos. El orden determinista hace que dos consultas
con los mismos datos produzcan el mismo hash, y que el diff muestre solo lo que cambió.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from .passive_policy import MAX_RESULTS, PROVIDERS
from .provider_client import ProviderError, ProviderResponse

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
MAX_FIELD = 2_000


def _text(value: Any) -> str:
    return _CONTROL_RE.sub(" ", str(value)).strip()[:MAX_FIELD] if value not in (None, "") else "-"


def _records(data: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ProviderError(f"estructura inesperada en la respuesta de {what}")
    return data


def _crtsh(data: Any) -> list[str]:
    lines = set()
    for cert in _records(data, "crt.sh"):
        names = " ".join(sorted({_text(n) for n in str(cert.get("name_value") or "").split("\n")}))
        lines.add(
            f"{_text(cert.get('not_before'))} → {_text(cert.get('not_after'))} | {names} | "
            f"emisor: {_text(cert.get('issuer_name'))} | serie: {_text(cert.get('serial_number'))}"
        )
    return sorted(lines, reverse=True)


def _internet_archive(data: Any) -> list[str]:
    if data == []:
        return []
    if not isinstance(data, list) or not all(isinstance(row, list) for row in data):
        raise ProviderError("estructura inesperada en la respuesta de Internet Archive")
    header, rows = [str(column) for column in data[0]], data[1:]
    if "original" not in header or "timestamp" not in header:
        raise ProviderError("estructura inesperada en la respuesta de Internet Archive")
    lines = set()
    for row in rows:
        item = dict(zip(header, row))  # noqa: B905 - filas cortas: faltan campos opcionales
        lines.add(
            f"{_text(item.get('original'))} | captura: {_text(item.get('timestamp'))} | "
            f"HTTP {_text(item.get('statuscode'))} | {_text(item.get('mimetype'))}"
        )
    return sorted(lines)


def _vcard_name(entity: dict[str, Any]) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                return _text(prop[3])
    return "-"


def _dicts(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = data.get(key)
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _rdap(data: Any) -> list[str]:
    if not isinstance(data, dict) or data.get("objectClassName") != "domain":
        raise ProviderError("estructura inesperada en la respuesta de RDAP")
    lines = [f"dominio: {_text(data.get('ldhName'))}"]
    status = data.get("status")
    lines += [f"estado: {_text(s)}" for s in sorted(map(str, status))] if status else []
    # Este evento cambia en cada consulta y generaría cambios falsos entre versiones.
    lines += sorted(
        f"evento: {_text(e.get('eventAction'))} {_text(e.get('eventDate'))}"
        for e in _dicts(data, "events")
        if e.get("eventAction") != "last update of RDAP database"
    )
    lines += sorted(f"servidor DNS: {_text(n.get('ldhName'))}" for n in _dicts(data, "nameservers"))
    # Solo el registrador: los contactos personales no se guardan (minimización de datos).
    lines += sorted(
        f"registrador: {_vcard_name(e)}"
        for e in _dicts(data, "entities")
        if "registrar" in (e.get("roles") or [])
    )
    return lines


def _gdelt(data: Any) -> list[str]:
    if data == {}:
        return []
    articles = data.get("articles") if isinstance(data, dict) else None
    lines = {
        f"{_text(a.get('seendate'))} | {_text(a.get('title'))} | {_text(a.get('url'))} | "
        f"{_text(a.get('domain'))} | {_text(a.get('language'))}"
        for a in _records(articles, "GDELT")
    }
    return sorted(lines, reverse=True)


_FORMATTERS: dict[str, Callable[[Any], list[str]]] = {
    "crtsh": _crtsh,
    "internet_archive": _internet_archive,
    "rdap": _rdap,
    "gdelt": _gdelt,
}


def render(response: ProviderResponse) -> tuple[str, str]:
    """Devuelve ``(título, texto)`` para guardar como página."""
    lines = _FORMATTERS[response.provider](response.data)
    title = f"{PROVIDERS[response.provider].label}: {response.indicator}"
    total = len(lines)
    if total > MAX_RESULTS:
        lines = lines[:MAX_RESULTS]
        lines.append(f"[{total - MAX_RESULTS} registros omitidos por el límite de {MAX_RESULTS}]")
    return title, "\n".join(lines) if lines else "Sin registros en el proveedor."
