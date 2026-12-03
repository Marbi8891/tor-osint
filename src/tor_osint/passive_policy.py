"""Política de red para la recopilación OSINT estrictamente pasiva.

Los indicadores investigados son datos de consulta, nunca destinos de conexión.
Los conectores deben usar exclusivamente proveedores registrados y HTTPS.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class PassivePolicyError(ValueError):
    """La operación incumple la política de recopilación pasiva."""


# Hosts de APIs de terceros cuyo uso previsto es consultar datos ya publicados.
# No añadir proveedores que visiten, escaneen o descarguen el objetivo.
PROVIDER_HOSTS: dict[str, frozenset[str]] = {
    "crtsh": frozenset({"crt.sh"}),
    "internet_archive": frozenset({"web.archive.org"}),
    "rdap": frozenset({"rdap.org"}),
    "gdelt": frozenset({"api.gdeltproject.org"}),
}


@dataclass(frozen=True)
class ProviderRequest:
    """Petición a un proveedor; la URL nunca puede ser la del objetivo."""

    provider: str
    url: str
    timeout: float = 15.0


def normalize_indicator(value: str) -> str:
    """Normaliza un dominio o IP para compararlo con destinos de red."""
    candidate = value.strip().rstrip(".").lower()
    if not candidate or any(ch in candidate for ch in "/?#@"):
        raise PassivePolicyError("indicador inválido")
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        if len(candidate) > 253 or not all(
            label and len(label) <= 63 and label[0] != "-" and label[-1] != "-"
            and all(ch.isalnum() or ch == "-" for ch in label)
            for label in candidate.split(".")
        ):
            raise PassivePolicyError("dominio o dirección IP inválidos") from None
        return candidate.encode("idna").decode("ascii")


def validate_provider_request(request: ProviderRequest, target: str) -> str:
    """Devuelve el host autorizado o rechaza la petición sin realizar red."""
    hosts = PROVIDER_HOSTS.get(request.provider)
    if hosts is None:
        raise PassivePolicyError("proveedor no registrado")
    if not 0 < request.timeout <= 60:
        raise PassivePolicyError("timeout fuera de rango")
    parsed = urlsplit(request.url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.hostname.lower() not in hosts
        or parsed.port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise PassivePolicyError("destino fuera de la allowlist HTTPS")
    host = parsed.hostname.lower()
    indicator = normalize_indicator(target)
    if host == indicator or host.endswith("." + indicator):
        raise PassivePolicyError("conexión directa al objetivo bloqueada")
    try:
        resolved_host = ipaddress.ip_address(host).compressed
    except ValueError:
        resolved_host = host
    try:
        resolved_target = ipaddress.ip_address(indicator).compressed
    except ValueError:
        resolved_target = indicator
    if resolved_host == resolved_target:
        raise PassivePolicyError("conexión directa al objetivo bloqueada")
    return host


def validate_redirect(location: str, target: str) -> None:
    """Rechaza redirecciones: los conectores pasivos no siguen redirects."""
    del location, target
    raise PassivePolicyError("las redirecciones están deshabilitadas en modo pasivo")
