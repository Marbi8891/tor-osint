"""Configuración: valores por defecto, variables de entorno y validación."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import __version__
from .passive_policy import MAX_TIMEOUT, PROVIDERS

log = logging.getLogger(__name__)

USER_AGENT = f"tor-osint/{__version__} (+https://github.com/Marbi8891/tor-osint)"

# Límites duros: ni el entorno ni la CLI pueden superarlos.
MAX_ALLOWED_BYTES = 20 * 1024 * 1024
MIN_DELAY = 1.0
MAX_QUERIES = 200
LEGACY_VARS = ("TOR_SOCKS", "TOR_TIMEOUT", "TOR_DELAY", "TOR_MAX_BYTES", "TOR_MAX_URLS")


class ConfigError(ValueError):
    """Valor de configuración inválido."""


@dataclass(frozen=True)
class Config:
    """Configuración inmutable de una ejecución. Por defecto no hay ninguna salida a la red."""

    providers: frozenset[str] = frozenset()
    timeout: float = 30.0
    delay: float = 5.0  # GDELT pide un máximo de una consulta cada 5 s
    max_bytes: int = 5 * 1024 * 1024
    max_queries: int = 25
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
        unknown = self.providers - PROVIDERS.keys()
        if unknown:
            raise ConfigError(
                f"proveedor desconocido: {', '.join(sorted(unknown))} "
                f"(disponibles: {', '.join(PROVIDERS)})"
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
    """Construye la configuración a partir de variables de entorno (``TOR_OSINT_*``)."""
    env = os.environ if env is None else env
    legacy = [name for name in LEGACY_VARS if env.get(name)]
    if legacy:
        log.warning("Variables sin efecto desde la versión 1.0: %s", ", ".join(legacy))
    base = Config()
    return Config(
        providers=parse_providers(env.get("TOR_OSINT_PROVIDERS", "")),
        timeout=float(_env_number(env, "TOR_OSINT_TIMEOUT", float, base.timeout)),
        delay=float(_env_number(env, "TOR_OSINT_DELAY", float, base.delay)),
        max_bytes=int(_env_number(env, "TOR_OSINT_MAX_BYTES", int, base.max_bytes)),
        max_queries=int(_env_number(env, "TOR_OSINT_MAX_QUERIES", int, base.max_queries)),
    ).validated()
