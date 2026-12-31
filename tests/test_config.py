import pytest

import tor_osint
from tor_osint.config import Config, ConfigError, load_config


def test_network_is_disabled_by_default():
    cfg = load_config({})
    assert cfg.providers == frozenset()
    assert cfg.timeout == 30 and cfg.delay == 5


def test_env_overrides():
    cfg = load_config(
        {
            "TOR_OSINT_PROVIDERS": "crtsh, RDAP",
            "TOR_OSINT_TIMEOUT": "10",
            "TOR_OSINT_DELAY": "1.5",
            "TOR_OSINT_MAX_BYTES": "4096",
            "TOR_OSINT_MAX_QUERIES": "3",
        }
    )
    assert cfg.providers == {"crtsh", "rdap"}
    assert (cfg.timeout, cfg.delay, cfg.max_bytes, cfg.max_queries) == (10, 1.5, 4096, 3)


@pytest.mark.parametrize(
    "env",
    [
        {"TOR_OSINT_PROVIDERS": "shodan"},
        {"TOR_OSINT_TIMEOUT": "abc"},
        {"TOR_OSINT_TIMEOUT": "0"},
        {"TOR_OSINT_TIMEOUT": "nan"},
        {"TOR_OSINT_TIMEOUT": "61"},
        {"TOR_OSINT_DELAY": "0"},  # el rate limiting no se puede desactivar
        {"TOR_OSINT_DELAY": "nan"},
        {"TOR_OSINT_MAX_BYTES": "999999999999"},
        {"TOR_OSINT_MAX_QUERIES": "0"},
        {"TOR_SOCKS": "sin-puerto"},
        {"TOR_TIMEOUT": "0"},
        {"TOR_DELAY": "0"},
        {"TOR_MAX_BYTES": "999999999999"},
    ],
)
def test_invalid_env_rejected(env):
    with pytest.raises(ConfigError):
        load_config(env)


def test_tor_settings_come_from_tor_variables():
    env = {
        "TOR_SOCKS": "127.0.0.1:9150",
        "TOR_TIMEOUT": "90",
        "TOR_DELAY": "3",
        "TOR_MAX_URLS": "7",
    }
    tor = load_config(env).tor
    assert (tor.socks, tor.timeout, tor.delay, tor.max_urls) == ("127.0.0.1:9150", 90, 3, 7)
    assert load_config(env).providers == frozenset()  # configurarlo no lo habilita


def test_cli_overrides_ignore_none_and_validate():
    cfg = Config().with_overrides(timeout=None, delay=3.0)
    assert cfg.timeout == 30 and cfg.delay == 3.0
    with pytest.raises(ConfigError):
        Config().with_overrides(max_bytes=10)


def test_version_matches_pyproject():
    from pathlib import Path

    pyproject = Path(__file__).parents[1].joinpath("pyproject.toml").read_text("utf-8")
    assert f'version = "{tor_osint.__version__}"' in pyproject
