from __future__ import annotations

import pytest

from conftest import make_onion
from tor_osint.passive_policy import (
    PROVIDER_HOSTS,
    PROVIDERS,
    PassivePolicyError,
    ProviderRequest,
    build_provider_request,
    normalize_indicator,
    query_indicator,
    validate_address,
    validate_provider_request,
    validate_redirect,
)


def test_allows_registered_provider_over_https():
    request = ProviderRequest("crtsh", "https://crt.sh/?q=example.com&output=json")
    assert validate_provider_request(request, "example.com") == "crt.sh"


@pytest.mark.parametrize(
    "url",
    [
        "http://crt.sh/?q=example.com",
        "https://evil.example/?q=example.com",
        "https://crt.sh.example.org/?q=example.com",
        "https://user:pass@crt.sh/?q=example.com",
        "https://crt.sh:8443/?q=example.com",
        "https://crt.sh/#fragment",
    ],
)
def test_rejects_untrusted_or_unsafe_destinations(url):
    with pytest.raises(PassivePolicyError):
        validate_provider_request(ProviderRequest("crtsh", url), "example.com")


def test_rejects_unknown_provider():
    with pytest.raises(PassivePolicyError):
        validate_provider_request(
            ProviderRequest("custom", "https://example.net/api"), "example.com"
        )


def test_rejects_direct_target_connection():
    with pytest.raises(PassivePolicyError, match="directa"):
        validate_provider_request(ProviderRequest("crtsh", "https://crt.sh/"), "crt.sh")


def test_rejects_redirects_even_to_allowlisted_provider():
    with pytest.raises(PassivePolicyError, match="redirecciones"):
        validate_redirect("https://crt.sh/", "example.com")


def test_normalizes_domain_and_ip():
    assert normalize_indicator("Example.COM.") == "example.com"
    assert normalize_indicator("8.8.8.8") == "8.8.8.8"


@pytest.mark.parametrize("indicator", ["", "https://example.com", "bad/name", "a..b"])
def test_rejects_invalid_indicators(indicator):
    with pytest.raises(PassivePolicyError):
        normalize_indicator(indicator)


def test_rejects_timeout_out_of_bounds():
    with pytest.raises(PassivePolicyError, match="timeout"):
        validate_provider_request(
            ProviderRequest("crtsh", "https://crt.sh/", timeout=120), "example.com"
        )


# --- regresiones de la 1.0 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "url"),
    [
        # /save hace que Internet Archive visite el objetivo: mismo host, efecto activo.
        ("internet_archive", "https://web.archive.org/save/http://example.com/"),
        ("internet_archive", "https://web.archive.org/web/2020/http://example.com/"),
        ("crtsh", "https://crt.sh/"),
        ("crtsh", "https://crt.sh/?q=otro.example.net&output=json"),  # indicador distinto
        ("crtsh", "https://crt.sh/?q=example.com&output=json&x=1"),
        ("crtsh", "https://crt.sh\t/?q=example.com&output=json"),
        ("crtsh", "https://crt.sh:443/?q=example.com&output=json"),
        ("crtsh", "https://crt.sh:99999/"),  # antes lanzaba ValueError sin controlar
        ("crtsh", "https://crt.sh\\@evil.example/?q=example.com&output=json"),
        ("rdap", "https://rdap.org/domain/example.com"),  # responde con redirecciones
    ],
)
def test_only_the_exact_provider_url_is_allowed(provider, url):
    with pytest.raises(PassivePolicyError):
        validate_provider_request(ProviderRequest(provider, url), "example.com")


@pytest.mark.parametrize(
    "value",
    [
        f"{make_onion('x')}.onion", "localhost", "intranet", "db.internal", "nas.local",
        "127.0.0.1", "10.0.0.1", "::1", "8.8.8.8", "169.254.169.254", "2130706433",
        "example.com/../x", "example.com%00", "a" * 64 + ".com", "example.com\n.evil.com",
    ],
)  # fmt: skip
def test_private_onion_and_ip_indicators_never_leave(value):
    for provider in ("crtsh", "internet_archive", "rdap"):
        with pytest.raises(PassivePolicyError):
            build_provider_request(provider, value)


def test_every_provider_builds_https_url_on_its_own_host():
    for name in PROVIDERS:
        request = build_provider_request(name, "example.com")
        assert request.url.startswith("https://")
        assert validate_provider_request(request, "example.com") in PROVIDER_HOSTS[name]


def test_target_that_is_a_provider_is_rejected():
    for provider, value in (
        ("crtsh", "crt.sh"), ("internet_archive", "archive.org"), ("rdap", "verisign.com"),
        ("gdelt", "gdeltproject.org"),
    ):  # fmt: skip
        with pytest.raises(PassivePolicyError):
            build_provider_request(provider, value)


def test_rdap_without_registered_server_is_rejected():
    with pytest.raises(PassivePolicyError, match="RDAP"):
        build_provider_request("rdap", "example.es")


def test_terms_cannot_inject_operators_or_onions():
    assert "%22acme+corp%22" in build_provider_request("gdelt", " acme  corp ").url
    for bad in ('acme" OR "x', "a", "x&mode=y=1", make_onion("t") + ".onion"):
        with pytest.raises(PassivePolicyError):
            query_indicator("gdelt", bad)


def test_idn_is_sent_in_ascii():
    assert query_indicator("crtsh", "ESPAÑA.com") == "xn--espaa-rta.com"


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1%eth0",
     "fd00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1", "100.64.0.1"],
)  # fmt: skip
def test_non_public_addresses_rejected(address):
    with pytest.raises(PassivePolicyError):
        validate_address(address)


def test_public_addresses_accepted():
    assert validate_address("8.8.8.8") == "8.8.8.8"
    assert validate_address("2606:4700::1111") == "2606:4700::1111"
