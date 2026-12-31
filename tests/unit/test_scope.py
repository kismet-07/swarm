import pytest

from swarm.security.scope import ScopeViolation, TargetScope


LAB_HOST = "0a12002d041087318247513800b80039.web-security-academy.net"


def test_scope_normalizes_default_http_port() -> None:
    scope = TargetScope.from_target_url("http://8.8.8.8/")
    assert scope.target_url == "http://8.8.8.8:80/"
    assert scope.is_ip_literal is True


def test_scope_accepts_exact_authorized_ip_origin() -> None:
    scope = TargetScope.from_target_url("http://8.8.8.8:8080/")
    scope.validate_request_url("http://8.8.8.8:8080/")


def test_scope_accepts_exact_port_swigger_lab_hostname() -> None:
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    assert scope.host == LAB_HOST
    assert scope.target_url == f"https://{LAB_HOST}:443/"
    assert scope.is_ip_literal is False
    scope.validate_request_url(f"https://{LAB_HOST}/")


@pytest.mark.parametrize(
    "url",
    [
        "http://8.8.8.8/path",
        "http://127.0.0.1/",
        "http://192.168.56.101:8080/",
        "http://10.0.0.1/",
        "http://8.8.8.8/?x=1",
        "http://user:pass@8.8.8.8/",
        "ftp://8.8.8.8/",
        "https://*.web-security-academy.net/",
        "https://bad_host.example/",
        "https://host.example./",
        "https://host.example:/",
    ],
)
def test_scope_rejects_invalid_or_ambiguous_targets(url: str) -> None:
    with pytest.raises(ScopeViolation):
        TargetScope.from_target_url(url)


def test_scope_rejects_different_host_scheme_or_port() -> None:
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    for url in (
        "https://portswigger.net/",
        "https://other.web-security-academy.net/",
        f"http://{LAB_HOST}/",
        f"https://{LAB_HOST}:444/",
        f"https://{LAB_HOST}/path",
        f"https://{LAB_HOST}/?x=1",
        f"https://user@{LAB_HOST}/",
    ):
        with pytest.raises(ScopeViolation):
            scope.validate_request_url(url)


def test_scope_rejects_ipv4_mapped_ipv6() -> None:
    with pytest.raises(ScopeViolation):
        TargetScope.from_target_url("http://[::ffff:192.0.2.1]/")
