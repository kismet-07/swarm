"""Narrow loopback-only scope and transport for the DVWA SQLi lab."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

from swarm.config import Settings
from swarm.security.scope import ScopeViolation


_ALLOWED_SQLI_VALUES = frozenset({"1", "1' AND '1'='1", "1' AND '1'='2"})


@dataclass(frozen=True)
class LocalLabScope:
    """Only the local DVWA instance on 127.0.0.1:80 is in scope."""

    target_url: str
    host: str = "127.0.0.1"
    port: int = 80
    base_path: str = "/dvwa"
    endpoint_path: str = "/dvwa/vulnerabilities/sqli/"

    def __post_init__(self) -> None:
        expected = (
            "http://127.0.0.1:80/dvwa",
            "127.0.0.1",
            80,
            "/dvwa",
            "/dvwa/vulnerabilities/sqli/",
        )
        actual = (
            self.target_url,
            self.host,
            self.port,
            self.base_path,
            self.endpoint_path,
        )
        if actual != expected:
            raise ScopeViolation("Local DVWA scope fields are fixed and cannot be overridden.")

    @classmethod
    def from_target_url(cls, target_url: str) -> "LocalLabScope":
        try:
            parsed = urlsplit(target_url)
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ScopeViolation("Local lab target URL is malformed.") from exc
        if parsed.scheme != "http" or host is None:
            raise ScopeViolation("The DVWA lab must use an HTTP loopback URL.")
        if parsed.netloc.endswith(":"):
            raise ScopeViolation("An empty explicit port is not allowed.")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Credentials are not permitted in the target URL.")
        if parsed.query or parsed.fragment:
            raise ScopeViolation("Query strings and fragments are not allowed in the target URL.")
        if host != "127.0.0.1":
            raise ScopeViolation("The DVWA lab target must be exactly 127.0.0.1; DNS and LAN hosts are denied.")
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ScopeViolation("The local lab target must be an IP literal.") from exc
        if not address.is_loopback or str(address) != "127.0.0.1":
            raise ScopeViolation("Only IPv4 loopback 127.0.0.1 is permitted.")
        if port not in (None, 80):
            raise ScopeViolation("The DVWA lab is restricted to TCP port 80.")
        if parsed.path not in ("", "/", "/dvwa", "/dvwa/"):
            raise ScopeViolation("The target path must identify the local /dvwa installation.")
        return cls(target_url="http://127.0.0.1:80/dvwa")

    def request_url(self, identifier: str) -> str:
        if identifier not in _ALLOWED_SQLI_VALUES:
            raise ValueError("Only the three fixed DVWA boolean-verification values are permitted.")
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in identifier):
            raise ValueError("SQLi test value contains a control character.")
        query = urlencode((("id", identifier), ("Submit", "Submit")))
        return f"http://127.0.0.1:80{self.endpoint_path}?{query}"


@dataclass(frozen=True)
class LocalLabResponse:
    requested_url: str
    status_code: int
    duration_ms: int
    response_bytes: int
    body_sha256: str
    body: bytes


def validate_dvwa_cookie(cookie_header: str) -> str:
    """Accept only the two expected DVWA cookies; never log or persist them."""
    if not isinstance(cookie_header, str) or len(cookie_header) > 512 or any(
        char in cookie_header for char in "\r\n"
    ):
        raise ValueError("DVWA cookie header is malformed.")
    values: dict[str, str] = {}
    for item in cookie_header.split(";"):
        if "=" not in item:
            raise ValueError("DVWA cookie header contains an invalid item.")
        name, value = (part.strip() for part in item.split("=", 1))
        if name not in {"PHPSESSID", "security"} or name in values:
            raise ValueError("Only one PHPSESSID and one security cookie are accepted.")
        values[name] = value
    session_id = values.get("PHPSESSID", "")
    if not re.fullmatch(r"[A-Za-z0-9,-]{8,128}", session_id):
        raise ValueError("PHPSESSID is missing or invalid.")
    if values.get("security") != "low":
        raise ValueError("DVWA security cookie must be exactly security=low.")
    return f"PHPSESSID={session_id}; security=low"


class LocalLabHttpClient:
    """GET-only, fixed-loopback HTTP transport with bounded response capture."""

    def __init__(self, settings: Settings) -> None:
        self._timeout = settings.http_timeout_seconds
        self._max_response_bytes = settings.max_response_bytes

    def get(self, scope: LocalLabScope, identifier: str, cookie_header: str) -> LocalLabResponse:
        requested_url = scope.request_url(identifier)
        safe_cookie = validate_dvwa_cookie(cookie_header)
        target = scope.endpoint_path + "?" + requested_url.split("?", 1)[1]
        started = time.monotonic()
        raw_socket: socket.socket | None = None
        response: http.client.HTTPResponse | None = None
        try:
            # A literal loopback address is used directly. No DNS lookup is possible.
            raw_socket = socket.create_connection(("127.0.0.1", 80), timeout=self._timeout)
            request = (
                f"GET {target} HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "User-Agent: SWARM-DVWA-Lab/0.1\r\n"
                "Accept: text/html\r\n"
                "Accept-Encoding: identity\r\n"
                f"Cookie: {safe_cookie}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            raw_socket.sendall(request)
            response = http.client.HTTPResponse(raw_socket)
            response.begin()
            body = response.read(self._max_response_bytes + 1)
            if len(body) > self._max_response_bytes:
                raise RuntimeError("DVWA response exceeded the configured evidence size limit.")
            return LocalLabResponse(
                requested_url=requested_url,
                status_code=response.status,
                duration_ms=round((time.monotonic() - started) * 1000),
                response_bytes=len(body),
                body_sha256=hashlib.sha256(body).hexdigest(),
                body=body,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise RuntimeError(f"Local DVWA HTTP request failed: {type(exc).__name__}.") from exc
        finally:
            if response is not None:
                response.close()
            if raw_socket is not None:
                raw_socket.close()
