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
    ],
)
def test_invalid_env_rejected(env):
    with pytest.raises(ConfigError):
        load_config(env)


def test_legacy_variables_are_ignored_with_warning(caplog):
    assert load_config({"TOR_SOCKS": "127.0.0.1:9050"}) == load_config({})
    assert "TOR_SOCKS" in caplog.text


def test_cli_overrides_ignore_none_and_validate():
    cfg = Config().with_overrides(timeout=None, delay=3.0)
    assert cfg.timeout == 30 and cfg.delay == 3.0
    with pytest.raises(ConfigError):
        Config().with_overrides(max_bytes=10)


def test_version_matches_pyproject():
    from pathlib import Path

    pyproject = Path(__file__).parents[1].joinpath("pyproject.toml").read_text("utf-8")
    assert f'version = "{tor_osint.__version__}"' in pyproject
