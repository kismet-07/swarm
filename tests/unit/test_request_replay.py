from __future__ import annotations

import pytest

from swarm.engines.scanner.engine import validate_replay_headers
from swarm.security.scanner_scope import ScannerTarget
from swarm.security.scope import ScopeViolation


def test_replay_headers_accept_custom_headers():
    assert validate_replay_headers("Accept: application/json\nX-Test: hello") == (
        ("Accept", "application/json"), ("X-Test", "hello")
    )


@pytest.mark.parametrize("raw", [
    "Host: attacker.example",
    "Content-Length: 999",
    "Transfer-Encoding: chunked",
    "Connection: keep-alive",
    "Cookie: session=secret",
    "Bad Header: value",
    "X-Test: one\nX-Test: two",
])
def test_replay_headers_reject_framing_cookie_and_duplicate_names(raw):
    with pytest.raises(ValueError):
        validate_replay_headers(raw)


def test_replay_headers_reject_line_break_injection():
    with pytest.raises(ValueError):
        validate_replay_headers("X-Test: safe\r\nInjected: yes")


def test_replay_headers_enforce_count_and_size_limits():
    with pytest.raises(ValueError):
        validate_replay_headers("\n".join(f"X-{i}: v" for i in range(65)))
    with pytest.raises(ValueError):
        validate_replay_headers("X-Test: " + "a" * 5000)


def test_target_scope_path_prefix_does_not_match_prefix_lookalikes():
    target = ScannerTarget.from_url("https://example.com/app")
    assert target.allows_path("/app/search")
    assert not target.allows_path("/application/search")
    with pytest.raises(ScopeViolation):
        ScannerTarget.from_url("https://example.com/app?x=1")
