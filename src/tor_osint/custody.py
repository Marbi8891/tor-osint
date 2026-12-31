"""Integridad de las evidencias generadas (exportaciones e informes).

Qué garantiza y qué no:

- El SHA-256 de cada fichero detecta cambios respecto al manifiesto.
- Cada entrada incluye el hash de la anterior (``chain``): editar, borrar o reordenar una
  entrada rompe la cadena.
- Nada de lo anterior es autenticidad. Quien controle el equipo puede rehacer el manifiesto
  completo. Para detectarlo hay que guardar fuera la cabeza de la cadena (``tor-osint
  anchor``) y comprobarla después con ``verify --anchor``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .database import audit, current_actor, utc_now
from .fsutil import file_lock, write_atomic

MANIFEST_NAME = "manifest.json"
LOCK_NAME = ".manifest.lock"
GENESIS = "0" * 64
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    """SHA-256 de un fichero, leído por bloques."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_manifest(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"generator": "tor-osint", "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"manifiesto corrupto: {path}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"manifiesto con formato inesperado: {path}")
    if not all(isinstance(entry, dict) for entry in data["entries"]):
        raise ValueError(f"manifiesto con entradas inválidas: {path}")
    return data


def _artifact_path(manifest_dir: Path, name: str) -> Path:
    """Resuelve una ruta del manifiesto sin permitir salir del directorio de evidencias."""
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        raise ValueError("ruta de evidencia inválida")
    relative = Path(name)
    if any(part in ("", ".", "..") for part in relative.parts):
        raise ValueError("ruta de evidencia inválida")
    base = manifest_dir.resolve()
    target = (base / relative).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError("la ruta de evidencia sale del directorio autorizado") from exc
    return target


def _entry_hash(previous: str, entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "chain"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{previous}\n{canonical}".encode()).hexdigest()


def _chain(entries: list[dict[str, Any]]) -> tuple[list[str], list[int]]:
    """Hash acumulado tras cada entrada y posiciones donde no coincide con el guardado.

    Las entradas anteriores a la 1.0 no llevan ``chain``: se admiten solo al principio y
    quedan cubiertas por la primera entrada encadenada.
    """
    hashes: list[str] = []
    broken: list[int] = []
    previous, chained = GENESIS, False
    for position, entry in enumerate(entries, start=1):
        previous = _entry_hash(previous, entry)
        hashes.append(previous)
        stored = entry.get("chain")
        if stored is None and not chained:
            continue
        chained = True
        if stored != previous:
            broken.append(position)
    return hashes, broken


def save_artifact(
    conn: sqlite3.Connection, kind: str, base: Path, write: Callable[[], list[Path]]
) -> list[dict[str, Any]]:
    """Genera ficheros con ``write`` y los registra sin que otro proceso pueda intercalarse."""
    with file_lock(base / LOCK_NAME):
        paths = write()
        entries = [_record(path, kind, base) for path in paths]
    for entry in entries:
        audit(
            conn, f"artifact.{kind}", file=entry["file"], sha256=entry["sha256"],
            bytes=entry["bytes"], chain=entry["chain"],
        )  # fmt: skip
    return entries


def record_artifact(
    conn: sqlite3.Connection, path: Path, kind: str, manifest_dir: Path | None = None
) -> dict[str, Any]:
    """Registra en el manifiesto un fichero ya existente."""
    return save_artifact(conn, kind, manifest_dir or path.parent, lambda: [path])[0]


def _record(path: Path, kind: str, base: Path) -> dict[str, Any]:
    base = base.resolve()
    artifact = path.resolve()
    try:
        name = artifact.relative_to(base).as_posix()
    except ValueError as exc:
        raise ValueError("el artefacto debe estar dentro del directorio del manifiesto") from exc
    if not artifact.is_file():
        raise ValueError("el artefacto debe ser un fichero regular")
    manifest_path = base / MANIFEST_NAME
    manifest = _load_manifest(manifest_path)
    entries = manifest["entries"]
    hashes, broken = _chain(entries)
    if broken:
        raise ValueError(
            f"la cadena del manifiesto está rota en la entrada {broken[0]}: "
            "ejecuta 'tor-osint verify' y aparta ese manifiesto antes de continuar"
        )
    entry: dict[str, Any] = {
        "file": name,
        "kind": kind,
        "sha256": sha256_file(artifact),
        "bytes": artifact.stat().st_size,
        "created_at": utc_now(),
        "actor": current_actor(),
        "tool_version": __version__,
    }
    entry["chain"] = _entry_hash(hashes[-1] if hashes else GENESIS, entry)
    entries.append(entry)
    write_atomic(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return entry


@dataclass(frozen=True)
class VerifyResult:
    """Resultado de verificar un manifiesto."""

    ok: list[str]
    modified: list[str]
    missing: list[str]
    unregistered: list[str] = field(default_factory=list)
    chain_broken_at: list[int] = field(default_factory=list)
    head: str = GENESIS
    entries: int = 0
    anchor_ok: bool | None = None  # None: no se ha comparado con ningún ancla

    @property
    def passed(self) -> bool:
        """Ficheros intactos, cadena íntegra y, si se indicó un ancla, reconocida."""
        return not (
            self.modified or self.missing or self.chain_broken_at or self.anchor_ok is False
        )


def _read_verified_manifest(manifest_dir: Path) -> list[dict[str, Any]]:
    manifest_path = manifest_dir / MANIFEST_NAME
    if not manifest_path.exists():
        raise ValueError(f"no existe el manifiesto {manifest_path}: todavía no hay evidencias")
    return _load_manifest(manifest_path)["entries"]


def anchor(manifest_dir: Path) -> tuple[str, int]:
    """Cabeza de la cadena y número de entradas, para guardarla fuera de este equipo."""
    entries = _read_verified_manifest(manifest_dir)
    hashes, broken = _chain(entries)
    if broken:
        raise ValueError(f"la cadena del manifiesto está rota en la entrada {broken[0]}")
    return (hashes[-1] if hashes else GENESIS), len(entries)


def verify_manifest(manifest_dir: Path, expected_anchor: str | None = None) -> VerifyResult:
    """Comprueba hashes y cadena sin permitir rutas absolutas, traversal ni symlinks externos.

    ``expected_anchor`` puede ser la cabeza actual o cualquiera anterior: así un ancla antigua
    sigue siendo válida aunque después se hayan añadido evidencias.
    """
    entries = _read_verified_manifest(manifest_dir)
    latest: dict[str, dict[str, Any]] = {}
    for entry in entries:
        name = entry.get("file")
        digest = entry.get("sha256")
        if (
            not isinstance(name, str)
            or not isinstance(digest, str)
            or not _SHA256_RE.fullmatch(digest)
        ):
            raise ValueError("entrada de manifiesto inválida")
        _artifact_path(manifest_dir, name)
        latest[name] = entry
    hashes, broken = _chain(entries)

    ok, modified, missing = [], [], []
    for name, entry in sorted(latest.items()):
        path = _artifact_path(manifest_dir, name)
        if not path.exists():
            missing.append(name)
        elif not path.is_file():
            raise ValueError(f"la evidencia no es un fichero regular: {name}")
        elif sha256_file(path) != entry["sha256"]:
            modified.append(name)
        else:
            ok.append(name)
    unregistered = sorted(
        p.name
        for p in manifest_dir.iterdir()
        if p.is_file() and p.name != MANIFEST_NAME and p.name not in latest and p.name[0] != "."
    )
    anchor_ok = None
    if expected_anchor is not None:
        expected_anchor = expected_anchor.strip().lower()
        if not _SHA256_RE.fullmatch(expected_anchor):
            raise ValueError("el ancla debe ser un SHA-256 en hexadecimal")
        anchor_ok = expected_anchor in hashes
    return VerifyResult(
        ok, modified, missing, unregistered, broken,
        hashes[-1] if hashes else GENESIS, len(entries), anchor_ok,
    )  # fmt: skip
