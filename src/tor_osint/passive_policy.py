"""Política de red de la recopilación OSINT estrictamente pasiva.

El indicador investigado es un dato de consulta, nunca un destino de conexión. La
política no valida URLs arbitrarias por partes: **construye** la única URL permitida
para cada pareja (proveedor, indicador) y rechaza cualquier otra. Así no hay forma de
usar otra ruta del mismo host (p. ej. ``web.archive.org/save/``, que visita el objetivo).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urlsplit

MAX_TIMEOUT = 60.0
MAX_RESULTS = 1_000


class PassivePolicyError(ValueError):
    """La operación incumple la política de recopilación pasiva."""


# Servidores RDAP autoritativos por TLD (registro de arranque de IANA,
# https://data.iana.org/rdap/dns.json). No se usa rdap.org porque responde con
# redirecciones, que esta política prohíbe.
RDAP_BASES: dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "info": "https://rdap.identitydigital.services/rdap/",
    "dev": "https://pubapi.registry.google/rdap/",
    "app": "https://pubapi.registry.google/rdap/",
    "xyz": "https://rdap.centralnic.com/xyz/",
}


def _crtsh_url(domain: str) -> str:
    return "https://crt.sh/?" + urlencode({"q": domain, "output": "json"})


def _archive_url(domain: str) -> str:
    # Solo el índice CDX: lista capturas ya existentes, no crea ni descarga ninguna.
    return "https://web.archive.org/cdx/search/cdx?" + urlencode(
        {
            "url": domain,
            "matchType": "domain",
            "output": "json",
            "fl": "original,timestamp,statuscode,mimetype,digest",
            "collapse": "urlkey",
            "limit": MAX_RESULTS,
        }
    )


def _rdap_url(domain: str) -> str:
    tld = domain.rsplit(".", 1)[-1]
    if tld not in RDAP_BASES:
        raise PassivePolicyError(
            f"sin servidor RDAP registrado para .{tld} (disponibles: {', '.join(RDAP_BASES)})"
        )
    return f"{RDAP_BASES[tld]}domain/{quote(domain, safe='')}"


def _gdelt_url(term: str) -> str:
    return "https://api.gdeltproject.org/api/v2/doc/doc?" + urlencode(
        {"query": f'"{term}"', "mode": "ArtList", "format": "json", "maxrecords": 100}
    )


@dataclass(frozen=True)
class Provider:
    """Proveedor de datos ya publicados y la única URL que se le puede pedir."""

    label: str
    hosts: frozenset[str]
    build_url: Callable[[str], str]
    operator: str
    accepts_terms: bool = False
    min_delay: float = 5.0  # segundos entre consultas al mismo proveedor


# Allowlist cerrada. No añadir proveedores que visiten, escaneen o descarguen el objetivo.
PROVIDERS: dict[str, Provider] = {
    "crtsh": Provider(
        "crt.sh (Certificate Transparency)",
        frozenset({"crt.sh"}),
        _crtsh_url,
        operator="Sectigo",
        min_delay=13.0,  # límite publicado: 5 consultas por minuto e IP
    ),
    "internet_archive": Provider(
        "Internet Archive (índice de capturas)",
        frozenset({"web.archive.org"}),
        _archive_url,
        operator="Internet Archive",
    ),
    "rdap": Provider(
        "RDAP (datos registrales)",
        frozenset(urlsplit(base).hostname or "" for base in RDAP_BASES.values()),
        _rdap_url,
        operator="el registro del TLD",
    ),
    "gdelt": Provider(
        "GDELT (menciones en prensa)",
        frozenset({"api.gdeltproject.org"}),
        _gdelt_url,
        operator="GDELT Project",
        accepts_terms=True,
        min_delay=6.0,
    ),
}
PROVIDER_HOSTS: dict[str, frozenset[str]] = {name: p.hosts for name, p in PROVIDERS.items()}

# Nombres sin significado público o reservados: consultarlos solo filtraría datos internos.
_PRIVATE_SUFFIXES = frozenset(
    {"onion", "local", "localhost", "internal", "lan", "home", "corp", "intranet", "arpa", "i2p"}
)
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_TERM_RE = re.compile(r"[\w][\w .,&'-]{1,78}[\w.]")


def privacy_notice(provider: str, value: str) -> str:
    """Advertencia que se muestra antes de cada consulta externa."""
    spec = PROVIDERS[provider]
    return (
        f"{spec.label}: {spec.operator} recibirá tu IP y el indicador «{value}». "
        "La consulta no pasa por Tor."
    )


@dataclass(frozen=True)
class ProviderRequest:
    """Petición a un proveedor; la URL nunca puede ser la del objetivo."""

    provider: str
    url: str
    timeout: float = 30.0


def normalize_indicator(value: str) -> str:
    """Normaliza un dominio o IP para compararlo con destinos de red."""
    candidate = value.strip().rstrip(".").lower()
    if not candidate or any(ch in candidate for ch in "/?#@\\%"):
        raise PassivePolicyError("indicador inválido")
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        pass
    try:
        ascii_name = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise PassivePolicyError("dominio o dirección IP inválidos") from None
    if len(ascii_name) > 253 or not all(_LABEL_RE.fullmatch(lab) for lab in ascii_name.split(".")):
        raise PassivePolicyError("dominio o dirección IP inválidos")
    return ascii_name


def _public_domain(value: str) -> str:
    domain = normalize_indicator(value)
    labels = domain.split(".")
    if ":" in domain or labels[-1].isdigit():
        raise PassivePolicyError("los proveedores registrados solo admiten dominios, no IPs")
    if len(labels) < 2 or labels[-1] in _PRIVATE_SUFFIXES:
        raise PassivePolicyError(
            "solo se consultan dominios públicos: .onion y los nombres internos no salen del equipo"
        )
    return domain


def _reject_provider_as_target(spec: Provider, target: str) -> None:
    if any(host == target or host.endswith("." + target) for host in spec.hosts):
        raise PassivePolicyError("conexión directa al objetivo bloqueada")


def query_indicator(provider: str, value: str) -> str:
    """Forma canónica del indicador que se enviará a ``provider``, o ``PassivePolicyError``."""
    spec = PROVIDERS.get(provider)
    if spec is None:
        raise PassivePolicyError("proveedor no registrado")
    if spec.accepts_terms:
        term = " ".join(value.split())
        if not _TERM_RE.fullmatch(term):
            raise PassivePolicyError(
                "término inválido (3-80 caracteres: letras, números, espacios y . , & ' -)"
            )
        if ".onion" in term.lower():
            raise PassivePolicyError("las direcciones .onion nunca se envían a terceros")
        _reject_provider_as_target(spec, term.lower())
        return term
    domain = _public_domain(value)
    _reject_provider_as_target(spec, domain)
    return domain


def build_provider_request(provider: str, value: str, timeout: float = 30.0) -> ProviderRequest:
    """Única forma de crear una petición: la URL sale de la política, no del conector."""
    indicator = query_indicator(provider, value)
    request = ProviderRequest(provider, PROVIDERS[provider].build_url(indicator), timeout)
    validate_provider_request(request, indicator)
    return request


def validate_provider_request(request: ProviderRequest, target: str) -> str:
    """Devuelve el host autorizado o rechaza la petición sin realizar red."""
    spec = PROVIDERS.get(request.provider)
    if spec is None:
        raise PassivePolicyError("proveedor no registrado")
    if not 0 < request.timeout <= MAX_TIMEOUT:
        raise PassivePolicyError("timeout fuera de rango")
    indicator = query_indicator(request.provider, target)
    if request.url != spec.build_url(indicator):
        raise PassivePolicyError("destino fuera de la allowlist HTTPS")
    # Defensa en profundidad: comprueba también la propia tabla de proveedores.
    parsed = urlsplit(request.url)
    if parsed.scheme != "https" or parsed.netloc not in spec.hosts or parsed.fragment:
        raise PassivePolicyError("destino fuera de la allowlist HTTPS")
    return parsed.netloc


def validate_redirect(location: str, target: str) -> None:
    """Rechaza redirecciones: los conectores pasivos no siguen redirects."""
    del location, target
    raise PassivePolicyError("las redirecciones están deshabilitadas en modo pasivo")


def validate_address(address: str) -> str:
    """Exige una IP pública: impide que el DNS desvíe la conexión a la red interna (SSRF)."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    if not (mapped or ip).is_global or ip.is_multicast:
        raise PassivePolicyError("el proveedor resuelve a una dirección no pública")
    return str(ip)
