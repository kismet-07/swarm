"""Strict exact-origin scope validation for authorized lab targets."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


class ScopeViolation(ValueError):
    """Raised when a request is outside the explicitly authorized target."""


def _canonical_host(hostname: str) -> tuple[str, bool]:
    """Return a canonical IP/DNS host and whether it is an IP literal."""
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        if not hostname or hostname.endswith(".") or "%" in hostname:
            raise ScopeViolation("DNS hostname is empty or ambiguously formatted.")
        try:
            canonical = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ScopeViolation("DNS hostname is invalid.") from exc
        labels = canonical.split(".")
        label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        if len(canonical) > 253 or len(labels) < 2 or any(
            not label_pattern.fullmatch(label) for label in labels
        ):
            raise ScopeViolation("Target must use a valid fully-qualified DNS hostname.")
        return canonical, False

    if not address.is_global or address.is_multicast or address.is_unspecified:
        raise ScopeViolation("Private, loopback, reserved, unspecified, and multicast IP targets are denied.")
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None or address.ipv4_mapped is not None:
            raise ScopeViolation("Scoped and IPv4-mapped IPv6 addresses are not supported.")
    return address.compressed, True


@dataclass(frozen=True)
class TargetScope:
    """A single exact HTTP(S) origin; DNS names never imply wildcard scope."""

    target_url: str
    scheme: str
    host: str
    port: int
    path: str
    is_ip_literal: bool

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
        if parsed.netloc.endswith(":"):
            raise ScopeViolation("An empty explicit port is not allowed.")
        if not hostname or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Target must be an IP or DNS URL without credentials.")
        if "?" in target_url or "#" in target_url:
            raise ScopeViolation("Query strings and fragments are not allowed in a lab target URL.")
        if parsed.path not in {"", "/"}:
            raise ScopeViolation("The initial lab probe supports origin-root URLs only.")

        host, is_ip_literal = _canonical_host(hostname)
        port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ScopeViolation("Target port is outside the valid range.")

        url_host = f"[{host}]" if ":" in host else host
        normalized_url = f"{parsed.scheme}://{url_host}:{port}/"
        return cls(normalized_url, parsed.scheme, host, port, "/", is_ip_literal)

    def validate_request_url(self, request_url: str) -> None:
        try:
            parsed = urlsplit(request_url)
            hostname = parsed.hostname
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeViolation("Request URL is malformed.") from exc

        if not hostname or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Request URL must not contain credentials.")
        if parsed.netloc.endswith(":"):
            raise ScopeViolation("An empty explicit port is not allowed.")
        try:
            host, is_ip_literal = _canonical_host(hostname)
        except ScopeViolation as exc:
            raise ScopeViolation("Request URL host is invalid.") from exc

        port = explicit_port if explicit_port is not None else (
            443 if parsed.scheme == "https" else 80
        )
        if (
            parsed.scheme != self.scheme
            or host != self.host
            or is_ip_literal != self.is_ip_literal
            or port != self.port
            or parsed.path not in {"", self.path}
            or "?" in request_url
            or "#" in request_url
        ):
            raise ScopeViolation("Request URL does not exactly match the authorized origin.")
