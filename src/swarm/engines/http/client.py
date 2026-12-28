"""Pinned-IP, single-request HTTP transport for the initial lab probe.

DNS answers are resolved once, all answers are checked, and the TCP connection is
made directly to a validated IP address. TLS still uses the authorized hostname
for SNI and certificate verification. Redirects are never followed.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass

from swarm.config import Settings
from swarm.security.scope import ScopeViolation, TargetScope


@dataclass(frozen=True)
class HttpProbeResult:
    requested_url: str
    method: str
    status_code: int
    duration_ms: int
    response_bytes: int
    body_sha256: str


def _resolve_pinned_address(scope: TargetScope) -> str:
    """Resolve once and reject unsafe DNS answers before opening a socket."""
    if scope.is_ip_literal:
        return scope.host

    try:
        records = socket.getaddrinfo(
            scope.host,
            scope.port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise ScopeViolation("Target DNS resolution failed.") from exc

    addresses: list[str] = []
    for record in records:
        raw_address = record[4][0]
        scope_id = record[4][3] if len(record[4]) > 3 else 0
        if "%" in raw_address or scope_id:
            raise ScopeViolation("DNS returned a scoped address; request blocked.")
        try:
            address = ipaddress.ip_address(raw_address.split("%", 1)[0])
        except ValueError as exc:
            raise ScopeViolation("DNS returned an invalid address.") from exc
        if (
            not address.is_global
            or address.is_multicast
            or address.is_unspecified
            or (isinstance(address, ipaddress.IPv6Address) and (
                address.scope_id is not None or address.ipv4_mapped is not None
            ))
        ):
            raise ScopeViolation("DNS returned a non-public or ambiguous address; request blocked.")
        canonical = address.compressed
        if canonical not in addresses:
            addresses.append(canonical)

    if not addresses:
        raise ScopeViolation("Target DNS returned no usable addresses.")
    # Connect to this literal address. No second DNS lookup occurs in connect().
    return addresses[0]


class HttpAssessmentClient:
    """GET-only transport with DNS pinning, TLS verification, and bounded body reads."""

    def __init__(self, settings: Settings) -> None:
        self._timeout = settings.http_timeout_seconds
        self._max_response_bytes = settings.max_response_bytes

    def probe(self, scope: TargetScope) -> HttpProbeResult:
        scope.validate_request_url(scope.target_url)
        pinned_ip = _resolve_pinned_address(scope)
        started = time.monotonic()
        raw_socket: socket.socket | None = None
        tls_socket: ssl.SSLSocket | None = None
        response: http.client.HTTPResponse | None = None

        try:
            raw_socket = socket.create_connection(
                (pinned_ip, scope.port),
                timeout=self._timeout,
            )
            tls_context = ssl.create_default_context()
            if scope.scheme == "https":
                tls_socket = tls_context.wrap_socket(
                    raw_socket,
                    server_hostname=scope.host,
                )
                connection_socket = tls_socket
            else:
                connection_socket = raw_socket

            host_header = f"[{scope.host}]" if ":" in scope.host else scope.host
            default_port = 443 if scope.scheme == "https" else 80
            if scope.port != default_port:
                host_header = f"{host_header}:{scope.port}"

            request = (
                f"GET {scope.path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "User-Agent: SWARM-LabProbe/0.2\r\n"
                "Accept: */*\r\n"
                "Accept-Encoding: identity\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            connection_socket.sendall(request)

            response = http.client.HTTPResponse(connection_socket)
            response.begin()
            body = response.read(self._max_response_bytes)
            elapsed = round((time.monotonic() - started) * 1000)
            return HttpProbeResult(
                requested_url=scope.target_url,
                method="GET",
                status_code=response.status,
                duration_ms=elapsed,
                response_bytes=len(body),
                body_sha256=hashlib.sha256(body).hexdigest(),
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise RuntimeError(f"HTTP probe transport failed: {type(exc).__name__}.") from exc
        finally:
            if response is not None:
                response.close()
            if tls_socket is not None:
                tls_socket.close()
            elif raw_socket is not None:
                raw_socket.close()
