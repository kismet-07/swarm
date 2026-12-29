"""Tests for path-prefix-aware website scanner target parsing."""

import pytest

from swarm.security.scanner_scope import ScannerTarget
from swarm.security.scope import ScopeViolation


def test_accepts_local_path_path_prefix():
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    assert target.target_url == "http://127.0.0.1/app"
    assert target.path_prefix == "/app"
    assert target.is_loopback is True
    assert target.allows_path("/app")
    assert target.allows_path("/app/private/")
    assert not target.allows_path("/app-evil/")
    assert not target.allows_path("/admin")


def test_accepts_public_origin_with_path_prefix():
    target = ScannerTarget.from_url("https://example.com/app/")
    assert target.path_prefix == "/app"
    assert target.target_url == "https://example.com/app"


@pytest.mark.parametrize("url", [
    "http://10.0.0.1/",
    "http://172.16.0.10/",
    "http://192.168.136.111/store",
    "http://127.0.0.1/app",
])
def test_accepts_private_and_loopback_scanner_targets(url):
    target = ScannerTarget.from_url(url)
    assert target.is_ip_literal is True


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://169.254.1.10/",
        "http://127.0.0.1/app?x=1",
        "http://127.0.0.1/app#fragment",
        "http://127.0.0.1/app/../admin",
        "http://127.0.0.1/app%2fadmin",
        "http://127.0.0.1/app/%2e%2e/admin",
        "http://127.0.0.1:/app",
        "http://127.0.0.1\\/app",
    ],
)
def test_rejects_unsafe_scanner_targets(url):
    with pytest.raises(ScopeViolation):
        ScannerTarget.from_url(url)
