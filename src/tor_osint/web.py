"""Interfaz web local: API JSON + frontend estático, solo con la biblioteca estándar.

Modelo de amenazas: la interfaz corre en la máquina del investigador y muestra
contenido remoto no confiable. Por eso:

- exige una sesión: la URL con clave que imprime ``tor-osint web`` la abre con una cookie
  ``HttpOnly; SameSite=Strict`` (loopback no protege frente a otros usuarios del equipo);
- solo escucha en loopback y valida la cabecera ``Host`` (frente a DNS rebinding);
- toda petición POST exige ``Content-Type: application/json`` y un token CSRF
  aleatorio por proceso (y, si viene, un ``Origin`` propio);
- las respuestas llevan una CSP estricta (sin scripts inline ni recursos externos);
- el frontend pinta los datos con ``textContent``, nunca como HTML.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import threading
from contextlib import closing
from dataclasses import asdict, dataclass, field
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from socketserver import TCPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from . import __version__
from .changes import recent_changes
from .collect import StoreResult, collect_all, import_document, runnable_sources
from .config import Config
from .custody import save_artifact
from .database import (
    connect,
    count_pages,
    get_page,
    has_fts,
    ioc_history,
    ioc_type_counts,
    ioc_values,
    list_pages,
    page_iocs,
    pages_for_ioc,
    status_counts,
    utc_now,
)
from .dedup import find_duplicates
from .enrich import cve_details
from .interop import export_artifacts
from .ioc import CLI_IOC_TYPES, candidate_normalizations, normalize_any
from .notes import list_notes, tags_for
from .provider_client import ProviderClient
from .registry import (
    add_source,
    get_source,
    list_sources,
    provider_catalog,
    remove_source,
    source_history,
    update_source,
)
from .report import write_report
from .search import regex_search, search_fts, search_text
from .watch import count_open_alerts
from .web_research import ResearchApi

log = logging.getLogger(__name__)

MAX_BODY_BYTES = 64 * 1024
MAX_IMPORT_BODY_BYTES = 14 * 1024 * 1024  # ~10 MiB de documento en base64
MAX_PAGE_TEXT = 100_000
STATIC_FILES = {
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/core.js": ("core.js", "text/javascript; charset=utf-8"),
    "/static/sources.js": ("sources.js", "text/javascript; charset=utf-8"),
    "/static/status.js": ("status.js", "text/javascript; charset=utf-8"),
    "/static/views.js": ("views.js", "text/javascript; charset=utf-8"),
    "/static/research.js": ("research.js", "text/javascript; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
}
APP_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
TOKEN_ENV = "TOR_OSINT_WEB_TOKEN"  # noqa: S105 - nombre de la variable, no un secreto
MIN_TOKEN_LEN = 16
EXPORT_FILES = {
    "json": ("results.json", "application/json; charset=utf-8"),
    "csv": ("results.csv", "text/csv; charset=utf-8"),
    "stix": ("results.stix.json", "application/json; charset=utf-8"),
    "misp": ("results.misp.json", "application/json; charset=utf-8"),
}
LOGIN_HTML = """<!doctype html><html lang="es"><head><meta charset="utf-8"><title>tor-osint</title>
<link rel="stylesheet" href="/static/style.css"></head><body><main><h1>Sesión no iniciada</h1>
<p>Abre el enlace completo que imprime <code>tor-osint web</code> en la terminal
(en Docker: <code>docker compose logs web</code>). Contiene la clave de esta sesión.</p>
</main></body></html>"""
_PAGE_RE = re.compile(r"^/api/pages/(\d{1,12})(/history)?$")
_SOURCE_RE = re.compile(r"^/api/sources/(\d{1,12})/history$")


class HttpError(Exception):
    """Error controlado que se devuelve al cliente como JSON."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class CollectJob:
    """Estado de la recopilación en segundo plano (solo una a la vez)."""

    state: str = "idle"  # idle | running | done | error
    started_at: str | None = None
    finished_at: str | None = None
    total: int = 0
    current: int = 0
    current_name: str | None = None
    stored: list[str] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    skipped: int = 0
    new: int = 0
    changed: int = 0
    alerts: int = 0
    error: str | None = None


def is_loopback(host: str) -> bool:
    """``True`` si ``host`` es localhost o una IP de loopback."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _rows(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def _int_param(query: dict[str, list[str]], name: str, default: int, lo: int, hi: int) -> int:
    raw = query.get(name, [str(default)])[0]
    try:
        value = int(raw)
    except ValueError as exc:
        raise HttpError(HTTPStatus.BAD_REQUEST, f"{name} debe ser un entero") from exc
    return max(lo, min(hi, value))


def _str_param(query: dict[str, list[str]], name: str) -> str:
    value = query.get(name, [""])[0].strip()
    if not value:
        raise HttpError(HTTPStatus.BAD_REQUEST, f"falta el parámetro {name}")
    return value


class WebApp(ResearchApi):
    """Lógica de la aplicación web, independiente del servidor HTTP."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.csrf_token = secrets.token_urlsafe(32)
        self.access_token = os.environ.get(TOKEN_ENV) or secrets.token_urlsafe(24)
        if len(self.access_token) < MIN_TOKEN_LEN:
            raise ValueError(f"{TOKEN_ENV} debe tener al menos {MIN_TOKEN_LEN} caracteres")
        self.session_id = secrets.token_urlsafe(32)
        self.cookie_name = "tor_osint"
        self.client = ProviderClient(config)
        self.allowed_hosts: set[str] = set()
        self.job = CollectJob()
        self._job_lock = threading.Lock()

    def set_port(self, *ports: int) -> None:
        """Fija los valores válidos de la cabecera Host (loopback) para los puertos dados."""
        self.cookie_name = f"tor_osint_{ports[0]}"  # las cookies no distinguen puertos
        self.allowed_hosts = {
            f"{host}:{port}" for port in ports for host in ("127.0.0.1", "localhost", "[::1]")
        }

    def login_path(self) -> str:
        """Ruta (sin barra inicial) que abre la sesión en el navegador."""
        return "login?" + urlencode({"token": self.access_token})

    def valid_token(self, token: str) -> bool:
        """Compara la clave de acceso en tiempo constante."""
        return hmac.compare_digest(token.encode(), self.access_token.encode())

    def db(self) -> closing[sqlite3.Connection]:
        """Conexión nueva por petición (el servidor atiende cada petición en un hilo)."""
        return closing(connect(self.config.database))

    # --- páginas estáticas --------------------------------------------------

    def index_html(self) -> bytes:
        """Devuelve ``index.html`` con el token CSRF incrustado en una etiqueta meta."""
        template = resources.files("tor_osint").joinpath("static/index.html").read_text("utf-8")
        return template.replace("{{CSRF_TOKEN}}", self.csrf_token).encode("utf-8")

    @staticmethod
    def static_file(name: str) -> bytes:
        """Lee un fichero de la lista blanca de estáticos."""
        return resources.files("tor_osint").joinpath(f"static/{name}").read_bytes()

    # --- API GET -------------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        """Datos del panel principal."""
        with self.db() as conn:
            sources = list_sources(conn)
            types = ioc_type_counts(conn)
            return {
                "open_alerts": count_open_alerts(conn),
                "recent_changes": recent_changes(conn, 10),
                "version": __version__,
                "sources": len(sources),
                "active_queries": sum(
                    s["kind"] == "provider" and s["status"] == "active" for s in sources
                ),
                "providers": provider_catalog(self.config.providers),
                "pages": count_pages(conn),
                "duplicates": len(find_duplicates(conn)),
                "iocs_distinct": sum(t[1] for t in types),
                "ioc_types": [{"type": t, "distinct": d, "total": n} for t, d, n in types],
                "status_counts": [{"status": s, "pages": n} for s, n in status_counts(conn)],
                "database": str(self.config.database),
            }

    def sources(self) -> dict[str, Any]:
        """Fuentes registradas y catálogo de proveedores."""
        with self.db() as conn:
            return {
                "items": _rows(list_sources(conn)),
                "providers": provider_catalog(self.config.providers),
            }

    def source_events(self, source_id: int) -> dict[str, Any]:
        """Historial de una fuente."""
        with self.db() as conn:
            return {"items": source_history(conn, source_id)}

    def settings(self) -> dict[str, Any]:
        """Configuración efectiva de esta ejecución (solo lectura)."""
        config = self.config
        return {
            "version": __version__,
            "database": str(config.database),
            "results_dir": str(config.results_dir),
            "providers": provider_catalog(config.providers),
            "timeout": config.timeout,
            "delay": config.delay,
            "max_bytes": config.max_bytes,
            "max_queries": config.max_queries,
            "tor": asdict(config.tor),
        }

    def pages(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Listado paginado de páginas."""
        limit = _int_param(query, "limit", 50, 1, 500)
        offset = _int_param(query, "offset", 0, 0, 10_000_000)
        with self.db() as conn:
            return {
                "total": count_pages(conn),
                "limit": limit,
                "offset": offset,
                "items": _rows(list_pages(conn, limit, offset)),
            }

    def page(self, page_id: int) -> dict[str, Any]:
        """Detalle de una página con texto (truncado), enlaces e IOCs."""
        with self.db() as conn:
            row = get_page(conn, page_id)
            if row is None:
                raise HttpError(HTTPStatus.NOT_FOUND, "página no encontrada")
            iocs = _rows(page_iocs(conn, page_id))
            notes = _rows(list_notes(conn, "page", str(page_id)))
            tags = tags_for(conn, "page", str(page_id))
        text = row["text"] or ""
        return {
            "id": row["id"],
            "url": row["url"],
            "source": row["source"],
            "fetched_at": row["fetched_at"],
            "status": row["status"],
            "title": row["title"],
            "content_hash": row["content_hash"],
            "text": text[:MAX_PAGE_TEXT],
            "text_truncated": len(text) > MAX_PAGE_TEXT,
            "links": json.loads(row["links_json"] or "[]"),
            "iocs": iocs,
            "notes": notes,
            "tags": tags,
        }

    def search(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Búsqueda de texto completo (FTS5, con snippet) o literal (``mode=substring``)."""
        term = _str_param(query, "q")
        with self.db() as conn:
            if query.get("mode", [""])[0] != "substring" and has_fts(conn):
                return {"mode": "fts", "items": _rows(search_fts(conn, term))}
            return {"mode": "substring", "items": _rows(search_text(conn, term))}

    def regex(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Búsqueda por regex sobre datos locales."""
        pattern = _str_param(query, "pattern")
        max_matches = _int_param(query, "max", 20, 1, 200)
        with self.db() as conn:
            hits = regex_search(conn, pattern, max_matches)
        return {"items": [asdict(h) for h in hits]}

    def iocs(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Estadísticas y valores de IOCs, opcionalmente filtrados por tipo."""
        ioc_type = query.get("type", [""])[0] or None
        if ioc_type is not None and ioc_type not in CLI_IOC_TYPES:
            raise HttpError(HTTPStatus.BAD_REQUEST, "tipo de IOC desconocido")
        limit = _int_param(query, "limit", 200, 1, 5000)
        text = {
            k: query.get(k, [""])[0].strip() or None for k in ("match", "since", "until", "tag")
        }
        for name in ("since", "until"):
            if text[name] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text[name]):
                raise HttpError(HTTPStatus.BAD_REQUEST, f"{name} debe tener formato AAAA-MM-DD")
        source = _int_param(query, "source", 0, 0, 10**12) or None
        min_pages = _int_param(query, "min_pages", 1, 1, 100_000)
        with self.db() as conn:
            types = ioc_type_counts(conn)
            items = _rows(
                ioc_values(conn, ioc_type, limit, min_pages=min_pages, source_id=source, **text)
            )
            cvss = cve_details(conn, [i["value"] for i in items if i["type"] == "cve"])
        for item in items:
            if item["value"] in cvss:
                item["cvss"] = cvss[item["value"]]
        return {
            "types": [{"type": t, "distinct": d, "total": n} for t, d, n in types],
            "items": items,
        }

    def related(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Páginas en las que aparece un IOC concreto."""
        value = _str_param(query, "value")
        ioc_type, normalized = normalize_any(value)
        with self.db() as conn:
            rows = pages_for_ioc(conn, candidate_normalizations(value))
            history = _rows(ioc_history(conn, candidate_normalizations(value)))
            notes = _rows(list_notes(conn, "ioc", value))
            tags = tags_for(conn, "ioc", value)
            cvss = cve_details(conn, [normalized]).get(normalized) if ioc_type == "cve" else None
        return {
            "value": value,
            "normalized": normalized,
            "type": ioc_type,
            "items": _rows(rows),
            "history": history,
            "notes": notes,
            "tags": tags,
            "cvss": cvss,
        }

    def duplicates(self) -> dict[str, Any]:
        """Grupos de URLs con contenido idéntico."""
        with self.db() as conn:
            return {"items": [asdict(g) for g in find_duplicates(conn)]}

    def export(self, body: dict[str, Any]) -> tuple[bytes, str, str]:
        """Genera la exportación en ``results/`` y devuelve (contenido, tipo, nombre)."""
        fmt = body.get("format")
        if not isinstance(fmt, str) or fmt not in EXPORT_FILES:
            raise HttpError(HTTPStatus.BAD_REQUEST, "formato no soportado")
        filename, ctype = EXPORT_FILES[fmt]
        with self.db() as conn:
            artifacts = export_artifacts(conn, fmt, self.config.results_dir / filename)
        path = artifacts[-1 if body.get("table") == "iocs" else 0][0]
        return path.read_bytes(), ctype, path.name

    def report_html(self) -> bytes:
        """Contenido del último informe generado."""
        path = self.config.results_dir / "report.html"
        if not path.exists():
            raise HttpError(HTTPStatus.NOT_FOUND, "todavía no se ha generado el informe")
        return path.read_bytes()

    # --- API POST ------------------------------------------------------------

    def source_add(self, body: dict[str, Any]) -> dict[str, Any]:
        """Da de alta una fuente (acción explícita del investigador, sin conexión)."""
        provider = _opt_str(body, "provider")
        with self.db() as conn:
            source_id = add_source(
                conn,
                "provider" if provider else "reference",
                _opt_str(body, "locator") or "",
                provider=provider,
                name=_opt_str(body, "name"),
                category=_opt_str(body, "category"),
                reliability=_opt_str(body, "reliability") or "F",
            )
        return {"id": source_id}

    def source_update(self, body: dict[str, Any]) -> dict[str, Any]:
        """Modifica nombre, categoría, fiabilidad o estado."""
        changes = {
            k: _opt_str(body, k) for k in ("name", "category", "reliability", "status") if k in body
        }
        with self.db() as conn:
            update_source(conn, _source_id(body), **changes)
        return {"updated": True}

    def source_delete(self, body: dict[str, Any]) -> dict[str, Any]:
        """Elimina una fuente; sus páginas se conservan."""
        with self.db() as conn:
            remove_source(conn, _source_id(body))
        return {"deleted": True}

    def import_file(self, body: dict[str, Any]) -> dict[str, Any]:
        """Importa un documento enviado por el navegador en base64 (conserva los bytes)."""
        try:
            content = base64.b64decode(_opt_str(body, "content") or "", validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HttpError(HTTPStatus.BAD_REQUEST, "contenido base64 inválido") from exc
        with self.db() as conn:
            result = import_document(
                conn,
                content,
                _opt_str(body, "filename") or "",
                _source_id(body),
                url=_opt_str(body, "url"),
            )
        return asdict(result)

    def generate_report(self) -> dict[str, Any]:
        """Genera ``results/report.html``."""
        path = self.config.results_dir / "report.html"
        with self.db() as conn:
            entry = save_artifact(conn, "report", path.parent, lambda: [write_report(conn, path)])[
                0
            ]
        return {"path": str(path), "url": "/report", "sha256": entry["sha256"]}

    def collect_status(self) -> dict[str, Any]:
        """Estado de la recopilación en segundo plano."""
        with self._job_lock:
            data = asdict(self.job)
        data["failed"] = [{"name": n, "reason": r} for n, r in data["failed"]]
        return data

    def start_collect(self, body: dict[str, Any]) -> dict[str, Any]:
        """Consulta en segundo plano todas las fuentes activas o las indicadas."""
        ids = body.get("source_ids") or []
        if not isinstance(ids, list) or not all(type(i) is int for i in ids):
            raise HttpError(HTTPStatus.BAD_REQUEST, "source_ids debe ser una lista de enteros")
        if not self.config.providers:
            raise HttpError(
                HTTPStatus.CONFLICT,
                "las consultas externas están desactivadas: arranca con --providers",
            )
        if body.get("acknowledged") is not True:
            raise HttpError(
                HTTPStatus.PRECONDITION_REQUIRED, "falta aceptar la advertencia de privacidad"
            )
        with self.db() as conn:
            if ids:
                sources = [get_source(conn, i) for i in dict.fromkeys(ids)]
            else:
                sources = runnable_sources(conn, self.config.providers)
        total = sum(s["kind"] == "provider" for s in sources)
        if not total:
            raise HttpError(HTTPStatus.BAD_REQUEST, "no hay consultas activas")
        with self._job_lock:
            if self.job.state == "running":
                raise HttpError(HTTPStatus.CONFLICT, "ya hay una recopilación en curso")
            self.job = CollectJob(state="running", started_at=utc_now(), total=total)
        threading.Thread(target=self._run_collect, args=(ids,), daemon=True).start()
        return self.collect_status()

    def _run_collect(self, ids: list[int]) -> None:
        def progress(index: int, total: int, source: sqlite3.Row) -> None:
            with self._job_lock:
                self.job.current, self.job.total = index, total
                self.job.current_name = source["name"]

        try:
            with self.db() as conn:
                summary = collect_all(conn, self.client, ids or None, progress)
            stored: list[StoreResult] = summary.stored
            with self._job_lock:
                self.job.stored = [s.url for s in stored]
                self.job.failed = summary.failed
                self.job.skipped = summary.skipped
                self.job.new = sum(s.new for s in stored)
                self.job.changed = sum(bool(s.changes) for s in stored)
                self.job.alerts = sum(s.alerts for s in stored)
                self.job.state = "done"
        except Exception as exc:  # el hilo nunca debe morir en silencio
            log.exception("Error en la recopilación")
            with self._job_lock:
                self.job.state = "error"
                self.job.error = type(exc).__name__
        finally:
            with self._job_lock:
                self.job.finished_at = utc_now()
                self.job.current_name = None


def _opt_str(body: dict[str, Any], name: str) -> str | None:
    value = body.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise HttpError(HTTPStatus.BAD_REQUEST, f"{name} debe ser texto")
    return value


def _source_id(body: dict[str, Any]) -> int:
    value = body.get("id")
    if type(value) is not int:
        raise HttpError(HTTPStatus.BAD_REQUEST, "id debe ser un entero")
    return value


class LocalServer(ThreadingHTTPServer):
    """Servidor local que no resuelve nombres al arrancar."""

    daemon_threads = True

    def server_bind(self) -> None:
        # HTTPServer.server_bind llama a getfqdn(), que hace una consulta DNS inversa.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class RequestHandler(BaseHTTPRequestHandler):
    """Traduce HTTP a llamadas de ``WebApp`` y aplica los controles de seguridad."""

    server_version = f"tor-osint/{__version__}"
    sys_version = ""
    timeout = 30  # un cliente que no termina de enviar no retiene el hilo para siempre
    app: WebApp  # se asigna en make_server

    # --- utilidades ----------------------------------------------------------

    def log_message(self, fmt: str, *args: object) -> None:
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _send(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        csp: str = APP_CSP,
        extra: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data: object, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _check_host(self) -> None:
        if self.headers.get("Host", "") not in self.app.allowed_hosts:
            raise HttpError(HTTPStatus.MISDIRECTED_REQUEST, "cabecera Host no permitida")

    def _check_session(self) -> bool:
        """Cookie de sesión válida y petición originada en la propia interfaz."""
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            raise HttpError(HTTPStatus.FORBIDDEN, "petición de otro origen")
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(self.app.cookie_name)
        except CookieError:
            return False
        return cookie is not None and hmac.compare_digest(
            cookie.value.encode(), self.app.session_id.encode()
        )

    def _login(self, query: dict[str, list[str]]) -> None:
        if not self.app.valid_token(query.get("token", [""])[0]):
            raise HttpError(HTTPStatus.FORBIDDEN, "clave de acceso incorrecta")
        cookie = f"{self.app.cookie_name}={self.app.session_id}; Path=/; HttpOnly; SameSite=Strict"
        self._send(
            HTTPStatus.SEE_OTHER, b"", "text/plain", extra={"Location": "/", "Set-Cookie": cookie}
        )

    def _read_json(self, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
        """Valida CSRF, Origin y Content-Type, y parsea el cuerpo JSON."""
        token = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(token.encode(), self.app.csrf_token.encode()):
            raise HttpError(HTTPStatus.FORBIDDEN, "token CSRF inválido")
        origin = self.headers.get("Origin")
        if origin is not None:
            parsed_origin = urlsplit(origin)
            if (
                parsed_origin.scheme != "http"
                or parsed_origin.netloc not in self.app.allowed_hosts
                or parsed_origin.path
                or parsed_origin.query
                or parsed_origin.fragment
                or parsed_origin.username is not None
            ):
                raise HttpError(HTTPStatus.FORBIDDEN, "Origin no permitido")

        content_types = self.headers.get_all("Content-Type", [])
        media_type = (
            content_types[0].split(";", 1)[0].strip().lower() if len(content_types) == 1 else ""
        )
        if media_type != "application/json":
            raise HttpError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "se espera application/json")

        # Este servidor no implementa cuerpos chunked. Rechazarlos evita interpretar
        # de forma distinta el encuadre HTTP y mantiene un límite verificable.
        if self.headers.get("Transfer-Encoding") is not None:
            raise HttpError(HTTPStatus.BAD_REQUEST, "Transfer-Encoding no soportado")
        content_lengths = self.headers.get_all("Content-Length", [])
        if len(content_lengths) != 1 or not re.fullmatch(r"\d+", content_lengths[0].strip()):
            raise HttpError(HTTPStatus.BAD_REQUEST, "Content-Length inválido")
        length = int(content_lengths[0])
        if length > max_bytes:
            raise HttpError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "cuerpo demasiado grande")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        if len(raw) != length and length > 0:
            raise HttpError(HTTPStatus.BAD_REQUEST, "cuerpo incompleto")
        try:
            data = json.loads(raw or b"{}")
        except (ValueError, RecursionError) as exc:
            raise HttpError(HTTPStatus.BAD_REQUEST, "JSON inválido") from exc
        if not isinstance(data, dict):
            raise HttpError(HTTPStatus.BAD_REQUEST, "se espera un objeto JSON")
        return data

    def _guard(self, handler: Any) -> None:
        try:
            self._check_host()
            handler()
        except HttpError as exc:
            self._json({"error": exc.message}, exc.status)
        except ValueError as exc:  # p. ej. regex o término inválidos
            self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except sqlite3.Error:
            log.exception("Error de base de datos")
            self._json({"error": "error de base de datos"}, HTTPStatus.INTERNAL_SERVER_ERROR)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            log.exception("Error inesperado")
            self._json({"error": "error interno"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    # --- rutas ---------------------------------------------------------------

    def do_GET(self) -> None:
        self._guard(self._route_get)

    def do_HEAD(self) -> None:
        self._guard(self._route_get)

    def do_POST(self) -> None:
        self._guard(self._route_post)

    def _route_get(self) -> None:
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        app = self.app
        if path == "/login":
            self._login(query)
            return
        if not self._check_session():
            if path == "/static/style.css":  # la necesita la página de aviso
                self._send(HTTPStatus.OK, app.static_file("style.css"), STATIC_FILES[path][1])
            elif path.startswith("/api/"):
                raise HttpError(HTTPStatus.UNAUTHORIZED, "sesión no iniciada")
            else:
                self._send(HTTPStatus.UNAUTHORIZED, LOGIN_HTML.encode(), "text/html; charset=utf-8")
            return
        if path in ("/", "/index.html"):
            self._send(HTTPStatus.OK, app.index_html(), "text/html; charset=utf-8")
        elif path in STATIC_FILES:
            name, ctype = STATIC_FILES[path]
            self._send(HTTPStatus.OK, app.static_file(name), ctype)
        elif path == "/report":
            self._send(HTTPStatus.OK, app.report_html(), "text/html; charset=utf-8", REPORT_CSP)
        elif match := _PAGE_RE.match(path):
            page_id = int(match.group(1))
            self._json(app.history(page_id) if match.group(2) else app.page(page_id))
        elif match := _SOURCE_RE.match(path):
            self._json(app.source_events(int(match.group(1))))
        elif path in GET_ROUTES:
            self._json(GET_ROUTES[path](app, query))
        else:
            raise HttpError(HTTPStatus.NOT_FOUND, "ruta no encontrada")

    def _route_post(self) -> None:
        path = urlsplit(self.path).path
        if not self._check_session():
            raise HttpError(HTTPStatus.UNAUTHORIZED, "sesión no iniciada")
        if path == "/api/export":
            data, ctype, filename = self.app.export(self._read_json())
            disposition = {"Content-Disposition": f'attachment; filename="{filename}"'}
            self._send(HTTPStatus.OK, data, ctype, extra=disposition)
            return
        if path not in POST_ROUTES:
            raise HttpError(HTTPStatus.NOT_FOUND, "ruta no encontrada")
        body = self._read_json(MAX_IMPORT_BODY_BYTES if path == "/api/import" else MAX_BODY_BYTES)
        status = HTTPStatus.ACCEPTED if path == "/api/collect" else HTTPStatus.OK
        self._json(POST_ROUTES[path](self.app, body), status)


# Tablas de rutas: ruta → función(app, query|body). Las POST pasan antes por CSRF/Origin.
GET_ROUTES: dict[str, Any] = {
    "/api/summary": lambda app, q: app.summary(),
    "/api/sources": lambda app, q: app.sources(),
    "/api/pages": lambda app, q: app.pages(q),
    "/api/search": lambda app, q: app.search(q),
    "/api/regex": lambda app, q: app.regex(q),
    "/api/iocs": lambda app, q: app.iocs(q),
    "/api/related": lambda app, q: app.related(q),
    "/api/duplicates": lambda app, q: app.duplicates(),
    "/api/near-duplicates": lambda app, q: app.near_duplicates(q),
    "/api/collect": lambda app, q: app.collect_status(),
    "/api/settings": lambda app, q: app.settings(),
    "/api/timeline": lambda app, q: app.timeline(q),
    "/api/changes": lambda app, q: app.changes(q),
    "/api/diff": lambda app, q: app.diff(q),
    "/api/watchlist": lambda app, q: app.watchlist(),
    "/api/alerts": lambda app, q: app.alerts(q),
    "/api/annotations": lambda app, q: app.annotations(q),
    "/api/tags": lambda app, q: app.tags(q),
    "/api/graph": lambda app, q: app.graph(q),
    "/api/audit": lambda app, q: app.audit_log(q),
}
POST_ROUTES: dict[str, Any] = {
    "/api/sources": lambda app, b: app.source_add(b),
    "/api/sources/update": lambda app, b: app.source_update(b),
    "/api/sources/delete": lambda app, b: app.source_delete(b),
    "/api/import": lambda app, b: app.import_file(b),
    "/api/collect": lambda app, b: app.start_collect(b),
    "/api/report": lambda app, b: app.generate_report(),
    "/api/watch": lambda app, b: app.watch_add(b),
    "/api/watch/delete": lambda app, b: app.watch_delete(b),
    "/api/watch/scan": lambda app, b: app.watch_scan(b),
    "/api/alerts/ack": lambda app, b: app.alerts_ack(b),
    "/api/notes": lambda app, b: app.note_add(b),
    "/api/notes/delete": lambda app, b: app.note_delete(b),
    "/api/tags": lambda app, b: app.tag_add(b),
    "/api/tags/delete": lambda app, b: app.tag_delete(b),
    "/api/verify": lambda app, b: app.verify(b),
}


CONTAINER_ENV = "TOR_OSINT_CONTAINER"


def make_server(
    config: Config,
    host: str = "127.0.0.1",
    port: int = 8765,
    container: bool = False,
    public_port: int | None = None,
) -> LocalServer:
    """Crea el servidor (sin arrancarlo). ``port=0`` elige un puerto libre.

    Fuera de un contenedor solo se permite loopback. Con ``container=True`` (y la
    variable ``TOR_OSINT_CONTAINER=1``, que solo define la imagen Docker) se escucha en
    todas las interfaces *del contenedor*; Docker Compose publica el puerto solo en el
    127.0.0.1 del anfitrión y la validación de la cabecera Host sigue activa.
    ``public_port`` es el puerto publicado en el anfitrión si difiere del interno.
    """
    if container:
        if os.environ.get(CONTAINER_ENV) != "1":
            raise ValueError(
                f"--container solo funciona dentro de la imagen Docker ({CONTAINER_ENV}=1)"
            )
        host = "0.0.0.0"  # noqa: S104 - interfaz del contenedor, publicada solo en loopback
    elif not is_loopback(host):
        raise ValueError("por seguridad la interfaz web solo puede escuchar en loopback")
    app = WebApp(config)
    handler = type("BoundHandler", (RequestHandler,), {"app": app})
    server_cls = LocalServer
    if ":" in host:  # IPv6 (::1)
        server_cls = type("Server6", (LocalServer,), {"address_family": socket.AF_INET6})
    server = server_cls((host.strip("[]"), port), handler)
    ports = [server.server_address[1]]
    if public_port is not None:
        if not 1 <= public_port <= 65535:
            raise ValueError("puerto público fuera de rango")
        ports.append(public_port)
    app.set_port(*ports)
    server.app = app  # type: ignore[attr-defined]
    return server
