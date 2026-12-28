import hashlib
import io
import socket

import pytest

from swarm.config import Settings
from swarm.engines.http.client import HttpAssessmentClient, _resolve_pinned_address
from swarm.security.scope import ScopeViolation, TargetScope


LAB_HOST = "0a12002d041087318247513800b80039.web-security-academy.net"


def test_dns_resolution_rejects_private_or_mixed_answers(monkeypatch) -> None:
    def fake_getaddrinfo(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.7", 443)),
        ]

    monkeypatch.setattr("swarm.engines.http.client.socket.getaddrinfo", fake_getaddrinfo)
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    with pytest.raises(ScopeViolation):
        _resolve_pinned_address(scope)


def test_dns_resolution_returns_validated_literal(monkeypatch) -> None:
    def fake_getaddrinfo(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
        ]

    monkeypatch.setattr("swarm.engines.http.client.socket.getaddrinfo", fake_getaddrinfo)
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    assert _resolve_pinned_address(scope) == "8.8.8.8"


def test_http_probe_connects_to_pinned_ip_and_preserves_host_tls_identity(monkeypatch) -> None:
    captured = {}

    class FakeSocket:
        def __init__(self):
            self.output = io.BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nlab-ok"
            )
            self.sent = b""
            self.closed = False

        def sendall(self, data):
            self.sent = data

        def makefile(self, *_args, **_kwargs):
            return self.output

        def close(self):
            self.closed = True

    class FakeTLSContext:
        def wrap_socket(self, sock, *, server_hostname):
            captured["server_hostname"] = server_hostname
            return sock

    fake_socket = FakeSocket()

    def fake_getaddrinfo(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
        ]

    def fake_create_connection(address, timeout):
        captured["connect_address"] = address
        captured["timeout"] = timeout
        return fake_socket

    monkeypatch.setattr("swarm.engines.http.client.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("swarm.engines.http.client.socket.create_connection", fake_create_connection)
    monkeypatch.setattr("swarm.engines.http.client.ssl.create_default_context", FakeTLSContext)

    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    result = HttpAssessmentClient(Settings()).probe(scope)

    assert captured["connect_address"] == ("8.8.8.8", 443)
    assert captured["server_hostname"] == LAB_HOST
    assert f"Host: {LAB_HOST}\r\n".encode() in fake_socket.sent
    assert result.status_code == 200
    assert result.response_bytes == 6
    assert result.body_sha256 == hashlib.sha256(b"lab-ok").hexdigest()
    assert fake_socket.closed


def test_http_probe_rejects_out_of_scope_url_before_network(monkeypatch) -> None:
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("DNS/network must not run for invalid scope")

    monkeypatch.setattr("swarm.engines.http.client.socket.getaddrinfo", fail_if_called)
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    with pytest.raises(ScopeViolation):
        scope.validate_request_url("https://other.web-security-academy.net/")



def test_dns_resolution_failure_is_denied(monkeypatch) -> None:
    def fail_resolution(*_args, **_kwargs):
        raise socket.gaierror("temporary DNS failure")

    monkeypatch.setattr("swarm.engines.http.client.socket.getaddrinfo", fail_resolution)
    scope = TargetScope.from_target_url(f"https://{LAB_HOST}/")
    with pytest.raises(ScopeViolation, match="DNS resolution failed"):
        _resolve_pinned_address(scope)
