"""Strict exact-target scope validation for the first lab HTTP probe."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class ScopeViolation(ValueError):
    """Raised when a request is outside the explicitly authorized target."""


@dataclass(frozen=True)
class TargetScope:
    """A single exact IP-literal URL target; no wildcard or DNS scope."""

    target_url: str
    scheme: str
    host: str
    port: int
    path: str

    @classmethod
    def from_target_url(cls, target_url: str) -> "TargetScope":
        parsed = urlsplit(target_url)
        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolation("Only http and https target URLs are supported.")
        if not parsed.hostname or parsed.username or parsed.password:
            raise ScopeViolation("Target must be an IP-literal URL without credentials.")
        if parsed.query or parsed.fragment:
            raise ScopeViolation("Query strings and fragments are not allowed in a lab target URL.")
        if parsed.path not in {"", "/"}:
            raise ScopeViolation("The initial lab probe supports origin-root URLs only.")
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError as exc:
            raise ScopeViolation("The initial lab probe requires an IPv4 or IPv6 literal, not a DNS name.") from exc
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("Target URL contains an invalid port.") from exc
        if not 1 <= port <= 65535:
            raise ScopeViolation("Target port is outside the valid range.")
        host = address.compressed
        normalized_host = f"[{host}]" if address.version == 6 else host
        normalized_url = f"{parsed.scheme}://{normalized_host}:{port}/"
        return cls(normalized_url, parsed.scheme, host, port, "/")

    def validate_request_url(self, request_url: str) -> None:
        parsed = urlsplit(request_url)
        try:
            address = ipaddress.ip_address(parsed.hostname or "")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except (ValueError, TypeError) as exc:
            raise ScopeViolation("Request URL is not a valid IP-literal URL.") from exc
        if (
            parsed.scheme != self.scheme
            or address.compressed != self.host
            or port != self.port
            or parsed.path != self.path
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ScopeViolation("Request URL does not exactly match the authorized target.")
