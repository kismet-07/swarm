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
        try:
            parsed = urlsplit(target_url)
            hostname = parsed.hostname
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeViolation("Target URL is malformed.") from exc

        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolation("Only http and https target URLs are supported.")
        if not hostname or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Target must be an IP-literal URL without credentials.")
        if parsed.query or parsed.fragment:
            raise ScopeViolation("Query strings and fragments are not allowed in a lab target URL.")
        if parsed.path not in {"", "/"}:
            raise ScopeViolation("The initial lab probe supports origin-root URLs only.")

        try:
            address = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise ScopeViolation("The initial lab probe requires an IPv4 or IPv6 literal, not a DNS name.") from exc
        if address.is_unspecified or address.is_multicast:
            raise ScopeViolation("Unspecified and multicast addresses are not valid lab targets.")
        if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
            raise ScopeViolation("Scoped IPv6 addresses are not supported.")

        port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ScopeViolation("Target port is outside the valid range.")

        host = address.compressed
        normalized_host = f"[{host}]" if address.version == 6 else host
        normalized_url = f"{parsed.scheme}://{normalized_host}:{port}/"
        return cls(normalized_url, parsed.scheme, host, port, "/")

    def validate_request_url(self, request_url: str) -> None:
        try:
            parsed = urlsplit(request_url)
            hostname = parsed.hostname
            explicit_port = parsed.port
            address = ipaddress.ip_address(hostname or "")
        except ValueError as exc:
            raise ScopeViolation("Request URL is malformed or is not an IP-literal URL.") from exc

        port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        if (
            parsed.scheme != self.scheme
            or address.compressed != self.host
            or port != self.port
            or parsed.path not in {"", self.path}
            or parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
            or (isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None)
        ):
            raise ScopeViolation("Request URL does not exactly match the authorized target.")
