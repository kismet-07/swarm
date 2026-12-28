import pytest

from swarm.security.scope import ScopeViolation, TargetScope


def test_scope_normalizes_default_http_port() -> None:
    scope = TargetScope.from_target_url("http://192.168.56.101/")
    assert scope.target_url == "http://192.168.56.101:80/"


def test_scope_accepts_exact_authorized_origin() -> None:
    scope = TargetScope.from_target_url("http://192.168.56.101:8080/")
    scope.validate_request_url("http://192.168.56.101:8080/")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://192.168.56.101/path",
        "http://192.168.56.101/?x=1",
        "http://user:pass@192.168.56.101/",
        "ftp://192.168.56.101/",
    ],
)
def test_scope_rejects_non_lab_or_ambiguous_targets(url: str) -> None:
    with pytest.raises(ScopeViolation):
        TargetScope.from_target_url(url)


def test_scope_rejects_different_host_or_port() -> None:
    scope = TargetScope.from_target_url("http://192.168.56.101:8080/")
    with pytest.raises(ScopeViolation):
        scope.validate_request_url("http://192.168.56.102:8080/")
    with pytest.raises(ScopeViolation):
        scope.validate_request_url("http://192.168.56.101:8081/")
