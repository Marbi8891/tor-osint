from __future__ import annotations

import pytest

from tor_osint.passive_policy import (
    PassivePolicyError,
    ProviderRequest,
    normalize_indicator,
    validate_provider_request,
    validate_redirect,
)


def test_allows_registered_provider_over_https():
    request = ProviderRequest("crtsh", "https://crt.sh/?q=example.com")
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
        validate_provider_request(
            ProviderRequest("crtsh", "https://crt.sh/"), "crt.sh"
        )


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
