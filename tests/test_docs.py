"""La documentación describe el código real: comandos, enlaces y tests citados."""

import contextlib
import io
import re
import shlex
from pathlib import Path

import pytest

from tor_osint.cli import build_parser

ROOT = Path(__file__).parents[1]
CURRENT = [
    ROOT / name
    for name in (
        "README.md", "SECURITY.md", "CONTRIBUTING.md", "contrib/README.md", "docs/MANUAL.md",
        "docs/PASSIVE_OSINT.md", "docs/DECISIONS.md", "docs/PROJECT_AUDIT.md",
        "docs/IMPLEMENTATION_PLAN.md", "docs/SECURITY_AUDIT_1.0.0.md", "docs/RELEASE_CHECKLIST.md",
    )
]  # fmt: skip
pytestmark = pytest.mark.skipif(
    not all(p.exists() for p in CURRENT), reason="documentación incompleta (p. ej. en el sdist)"
)


def _commands():
    for path in CURRENT:
        for block in re.findall(r"```(?:bash|powershell)\n(.*?)```", path.read_text("utf-8"), re.S):
            for line in block.splitlines():
                line = line.split("  #")[0]
                line = re.sub(r"docker compose run --rm (?:cli|query|crawl) ", "tor-osint ", line)
                for part in line.split("&&"):
                    if part.strip().startswith("tor-osint "):
                        yield (
                            path.name,
                            part.strip().replace("<sha256>", "a" * 64).replace("<id-v3>", "a" * 56),
                        )


def test_documented_commands_parse():
    commands = list(_commands())
    assert len(commands) > 40
    parser = build_parser()
    for source, command in commands:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
            try:
                parser.parse_args(shlex.split(command, comments=True)[1:])
            except SystemExit as exc:
                assert exc.code == 0, f"{source}: {command}\n{errors.getvalue()}"


def _slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def test_relative_links_and_anchors_exist():
    for path in CURRENT:
        for target in re.findall(r"\]\(([^)\s]+)\)", path.read_text("utf-8")):
            if target.startswith(("http:", "https:")):
                continue
            name, _, anchor = target.partition("#")
            linked = (path.parent / name).resolve() if name else path
            assert linked.exists(), f"{path.name}: {target}"
            if anchor:
                headings = re.findall(r"^#+ (.+)$", linked.read_text("utf-8"), re.M)
                assert anchor in {_slug(h) for h in headings}, f"{path.name}: {target}"


def test_cited_tests_exist():
    names = set()
    for path in (ROOT / "tests").glob("test_*.py"):
        names |= {path.stem} | set(re.findall(r"^def (test_\w+)", path.read_text("utf-8"), re.M))
    for path in CURRENT:
        for cited in re.findall(r"`(test_\w+)(?:\.py)?`", path.read_text("utf-8")):
            assert cited in names, f"{path.name} cita {cited}"
