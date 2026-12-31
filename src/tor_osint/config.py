"""Configuración: valores por defecto, variables de entorno y validación."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import __version__
from .passive_policy import MAX_TIMEOUT, PROVIDERS

# Sin URL ni datos de contacto: vincularían al investigador con cada consulta.
USER_AGENT = f"tor-osint/{__version__}"

# Límites duros: ni el entorno ni la CLI pueden superarlos.
MAX_ALLOWED_BYTES = 20 * 1024 * 1024
MIN_DELAY = 1.0
MAX_QUERIES = 200
MAX_TOR_TIMEOUT = 300
MIN_TOR_DELAY = 0.5
MAX_REDIRECTS = 5
# Origen que contacta con servicios onion registrados. No es un proveedor de terceros:
# se habilita igual que ellos, pero la conexión llega a la propia fuente.
TOR = "tor"
ORIGINS = (*PROVIDERS, TOR)


class ConfigError(ValueError):
    """Valor de configuración inválido."""


@dataclass(frozen=True)
class TorConfig:
    """Límites del cliente Tor (variables ``TOR_*``)."""

    socks: str = "127.0.0.1:9050"
    # La primera conexión a un servicio onion (descriptor + circuito de rendezvous) suele
    # superar 30 s con un cliente Tor recién arrancado: 60 s evita falsos fallos.
    timeout: int = 60
    delay: float = 2.0
    max_bytes: int = 2 * 1024 * 1024
    max_urls: int = 100
    max_redirects: int = MAX_REDIRECTS

    def validated(self) -> TorConfig:
        """Valida los valores y devuelve ``self``."""
        parse_socks(self.socks)
        if not 1 <= self.timeout <= MAX_TOR_TIMEOUT:
            raise ConfigError(f"TOR_TIMEOUT debe estar entre 1 y {MAX_TOR_TIMEOUT} s")
        if not MIN_TOR_DELAY <= self.delay <= 3600:
            raise ConfigError(f"TOR_DELAY debe estar entre {MIN_TOR_DELAY} y 3600 s")
        if not 1024 <= self.max_bytes <= MAX_ALLOWED_BYTES:
            raise ConfigError(f"TOR_MAX_BYTES debe estar entre 1024 y {MAX_ALLOWED_BYTES}")
        if not 1 <= self.max_urls <= 10_000:
            raise ConfigError("TOR_MAX_URLS debe estar entre 1 y 10000")
        if not 0 <= self.max_redirects <= MAX_REDIRECTS:
            raise ConfigError(f"max_redirects debe estar entre 0 y {MAX_REDIRECTS}")
        return self


def parse_socks(value: str) -> tuple[str, int]:
    """Parsea ``host:puerto`` y valida el puerto."""
    host, sep, port_s = value.strip().rpartition(":")
    if not sep or not host or not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
        raise ConfigError(f"TOR_SOCKS inválido (esperado host:puerto): {value!r}")
    return host, int(port_s)


@dataclass(frozen=True)
class Config:
    """Configuración inmutable de una ejecución. Por defecto no hay ninguna salida a la red."""

    providers: frozenset[str] = frozenset()
    timeout: float = 30.0
    delay: float = 5.0  # cada proveedor puede exigir más (Provider.min_delay)
    max_bytes: int = 5 * 1024 * 1024
    max_queries: int = 25
    tor: TorConfig = field(default_factory=TorConfig)
    data_dir: Path = field(default_factory=lambda: Path("data"))
    results_dir: Path = field(default_factory=lambda: Path("results"))
    db_path: Path | None = None

    @property
    def database(self) -> Path:
        """Ruta efectiva de la base de datos SQLite."""
        return self.db_path or self.data_dir / "results.db"

    @property
    def raw_dir(self) -> Path:
        """Directorio de los originales sin redactar (solo con ``--save-raw``)."""
        return self.data_dir / "raw"

    def with_overrides(self, **overrides: object) -> Config:
        """Devuelve una copia con los valores no nulos de ``overrides`` aplicados y validada."""
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean).validated()

    def validated(self) -> Config:
        """Valida los valores y devuelve ``self``; lanza ``ConfigError`` si algo no es válido."""
        self.tor.validated()
        unknown = self.providers - set(ORIGINS)
        if unknown:
            raise ConfigError(
                f"proveedor desconocido: {', '.join(sorted(unknown))} "
                f"(disponibles: {', '.join(ORIGINS)})"
            )
        if not 1 <= self.timeout <= MAX_TIMEOUT:
            raise ConfigError(f"timeout debe estar entre 1 y {MAX_TIMEOUT:.0f} s")
        if not MIN_DELAY <= self.delay <= 3600:
            raise ConfigError(f"delay debe estar entre {MIN_DELAY:.0f} y 3600 s")
        if not 1024 <= self.max_bytes <= MAX_ALLOWED_BYTES:
            raise ConfigError(f"max_bytes debe estar entre 1024 y {MAX_ALLOWED_BYTES}")
        if not 1 <= self.max_queries <= MAX_QUERIES:
            raise ConfigError(f"max_queries debe estar entre 1 y {MAX_QUERIES}")
        return self


def parse_providers(value: str) -> frozenset[str]:
    """Lista separada por comas de proveedores habilitados."""
    return frozenset(part.strip().lower() for part in value.split(",") if part.strip())


def _env_number(env: Mapping[str, str], name: str, cast: type, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return cast(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} no es un número válido: {raw!r}") from exc


def load_config(env: Mapping[str, str] | None = None) -> Config:
    """Construye la configuración a partir de variables de entorno (``TOR_OSINT_*`` y ``TOR_*``)."""
    env = os.environ if env is None else env
    base, tor = Config(), TorConfig()
    return Config(
        providers=parse_providers(env.get("TOR_OSINT_PROVIDERS", "")),
        timeout=float(_env_number(env, "TOR_OSINT_TIMEOUT", float, base.timeout)),
        delay=float(_env_number(env, "TOR_OSINT_DELAY", float, base.delay)),
        max_bytes=int(_env_number(env, "TOR_OSINT_MAX_BYTES", int, base.max_bytes)),
        max_queries=int(_env_number(env, "TOR_OSINT_MAX_QUERIES", int, base.max_queries)),
        tor=TorConfig(
            socks=env.get("TOR_SOCKS") or tor.socks,
            timeout=int(_env_number(env, "TOR_TIMEOUT", int, tor.timeout)),
            delay=float(_env_number(env, "TOR_DELAY", float, tor.delay)),
            max_bytes=int(_env_number(env, "TOR_MAX_BYTES", int, tor.max_bytes)),
            max_urls=int(_env_number(env, "TOR_MAX_URLS", int, tor.max_urls)),
        ),
    ).validated()
