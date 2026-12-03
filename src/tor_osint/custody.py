"""Cadena de custodia de las evidencias generadas (exportaciones e informes).

Los hashes permiten detectar cambios respecto al manifiesto disponible. El manifiesto
local no es una raíz de confianza: debe anclarse externamente para demostrar
autenticidad frente a un actor capaz de modificar el directorio de resultados.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .database import audit, current_actor, utc_now

MANIFEST_NAME = "manifest.json"
_MANIFEST_LOCK = threading.Lock()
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


def record_artifact(
    conn: sqlite3.Connection, path: Path, kind: str, manifest_dir: Path | None = None
) -> dict[str, Any]:
    """Registra un artefacto con escritura serializada y sustitución atómica."""
    base = (manifest_dir or path.parent).resolve()
    artifact = path.resolve()
    try:
        name = artifact.relative_to(base).as_posix()
    except ValueError as exc:
        raise ValueError("el artefacto debe estar dentro del directorio del manifiesto") from exc
    if not artifact.is_file():
        raise ValueError("el artefacto debe ser un fichero regular")

    entry = {
        "file": name,
        "kind": kind,
        "sha256": sha256_file(artifact),
        "bytes": artifact.stat().st_size,
        "created_at": utc_now(),
        "actor": current_actor(),
        "tool_version": __version__,
    }
    manifest_path = base / MANIFEST_NAME
    base.mkdir(parents=True, exist_ok=True)

    # El servidor HTTP es multihilo. El bloqueo evita actualizaciones perdidas
    # entre peticiones concurrentes dentro del mismo proceso.
    with _MANIFEST_LOCK:
        manifest = _load_manifest(manifest_path)
        manifest["entries"].append(entry)
        fd, tmp_name = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=base)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, manifest_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    audit(conn, f"artifact.{kind}", file=name, sha256=entry["sha256"], bytes=entry["bytes"])
    return entry


@dataclass(frozen=True)
class VerifyResult:
    """Estado de cada fichero del manifiesto (última versión registrada de cada uno)."""

    ok: list[str]
    modified: list[str]
    missing: list[str]

    @property
    def passed(self) -> bool:
        """True si todos los ficheros existen y coinciden con su hash."""
        return not self.modified and not self.missing


def verify_manifest(manifest_dir: Path) -> VerifyResult:
    """Comprueba los hashes sin permitir rutas absolutas, traversal ni symlinks externos."""
    manifest_path = manifest_dir / MANIFEST_NAME
    if not manifest_path.exists():
        raise ValueError(f"no existe el manifiesto {manifest_path}")

    latest: dict[str, dict[str, Any]] = {}
    for entry in _load_manifest(manifest_path)["entries"]:
        name = entry.get("file")
        digest = entry.get("sha256")
        if (\n            not isinstance(name, str)\n            or not isinstance(digest, str)\n            or not _SHA256_RE.fullmatch(digest)\n        ):
            raise ValueError("entrada de manifiesto inválida")
        _artifact_path(manifest_dir, name)
        latest[name] = entry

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
    return VerifyResult(ok, modified, missing)
