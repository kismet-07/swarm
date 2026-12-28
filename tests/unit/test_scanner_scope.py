"""Tests for path-prefix-aware website scanner target parsing."""

import pytest

from swarm.security.scanner_scope import ScannerTarget
from swarm.security.scope import ScopeViolation


def test_accepts_local_dvwa_path_prefix():
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    assert target.target_url == "http://127.0.0.1/dvwa"
    assert target.path_prefix == "/dvwa"
    assert target.is_loopback is True
    assert target.allows_path("/dvwa")
    assert target.allows_path("/dvwa/vulnerabilities/sqli/")
    assert not target.allows_path("/dvwa-evil/")
    assert not target.allows_path("/admin")


def test_accepts_public_origin_with_path_prefix():
    target = ScannerTarget.from_url("https://example.com/app/")
    assert target.path_prefix == "/app"
    assert target.target_url == "https://example.com/app"


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://10.0.0.1/",
        "http://192.168.1.10/app",
        "http://127.0.0.1/dvwa?x=1",
        "http://127.0.0.1/dvwa#fragment",
        "http://127.0.0.1/dvwa/../admin",
        "http://127.0.0.1/dvwa%2fadmin",
        "http://127.0.0.1/dvwa/%2e%2e/admin",
        "http://127.0.0.1:/dvwa",
        "http://127.0.0.1\\/dvwa",
    ],
)
def test_rejects_unsafe_scanner_targets(url):
    with pytest.raises(ScopeViolation):
        ScannerTarget.from_url(url)
