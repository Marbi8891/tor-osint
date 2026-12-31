"""Regresión: el coste de analizar texto hostil debe crecer de forma lineal."""

import time

import pytest

from conftest import make_onion
from tor_osint.ioc import extract_iocs
from tor_osint.redact import redact

HOSTILE = {
    "puntos": "a.",
    "guiones": "a-",
    "arrobas": "a@a.",
    "esquemas": "a.b+",
    "jwt": "eyJaaaaaaaa-",
    "onion": "b" * 56 + ".onio",
    "onion_valida": make_onion("p") + ".onion.",
    "pgp": "AAAA ",
    "mixto": "x@y.z:a.b.c-",
}


@pytest.mark.parametrize("unit", HOSTILE.values(), ids=HOSTILE.keys())
def test_hostile_text_is_analysed_in_linear_time(unit):
    text = unit * (400_000 // len(unit))  # la versión 0.5 tardaba ~11 s con 40 000
    start = time.perf_counter()
    extract_iocs(redact(text))
    assert time.perf_counter() - start < 6
