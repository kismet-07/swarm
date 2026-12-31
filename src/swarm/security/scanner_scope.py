"""Path-prefix scope parsing for the general website Scanner UI.

The legacy TargetScope remains origin-root-only for the original lab probe.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from swarm.security.scope import ScopeViolation, _canonical_host


@dataclass(frozen=True)
class ScannerTarget:
    """One exact HTTP(S) host, port, and optional path prefix."""

    target_url: str
    scheme: str
    host: str
    port: int
    path_prefix: str
    is_ip_literal: bool
    is_loopback: bool

    @classmethod
    def from_url(cls, target_url: str) -> "ScannerTarget":
        if not isinstance(target_url, str) or not target_url or len(target_url) > 2048:
            raise ScopeViolation("Target URL is empty or too long.")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in target_url):
            raise ScopeViolation("Target URL contains control characters.")
        if "\\" in target_url or any(char.isspace() for char in target_url):
            raise ScopeViolation("Target URL contains invalid whitespace or backslashes.")

        try:
            parsed = urlsplit(target_url)
            hostname = parsed.hostname
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeViolation("Target URL is malformed.") from exc

        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolation("Only http and https target URLs are supported.")
        if not parsed.netloc or parsed.netloc.endswith(":"):
            raise ScopeViolation("Target URL has an invalid or empty port.")
        if not hostname or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Target URL must not contain credentials.")
        if parsed.query or parsed.fragment or "?" in target_url or "#" in target_url:
            raise ScopeViolation("Enter a target URL without a query string or fragment.")

        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            host, is_ip_literal = _canonical_host(hostname)
            is_loopback = False
        else:
            is_ip_literal = True
            is_loopback = address.is_loopback
            if isinstance(address, ipaddress.IPv6Address) and (
                address.scope_id is not None or address.ipv4_mapped is not None
            ):
                raise ScopeViolation("Scoped and IPv4-mapped IPv6 addresses are not supported.")
            # Private and loopback addresses are legitimate scanner targets for
            # authorized labs and internal assessments. Reject only address classes
            # that cannot identify a unicast host target.
            if address.is_multicast or address.is_unspecified or address.is_reserved or address.is_link_local:
                raise ScopeViolation(
                    "Reserved, unspecified, multicast, and link-local IP targets are denied."
                )
            host = address.compressed

        raw_path = parsed.path or "/"
        if not raw_path.startswith("/") or "//" in raw_path or re.search(r"%(?:2e|2f|5c)", raw_path, re.I):
            raise ScopeViolation("Target path prefix is malformed.")
        segments = raw_path.split("/")
        if any(segment in {".", ".."} for segment in segments):
            raise ScopeViolation("Target path must not contain dot segments.")
        if any(ord(char) < 0x20 for char in raw_path):
            raise ScopeViolation("Target path contains control characters.")
        path_prefix = raw_path.rstrip("/") or "/"

        port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ScopeViolation("Target port is outside the valid range.")
        display_host = f"[{host}]" if ":" in host else host
        default_port = 443 if parsed.scheme == "https" else 80
        port_suffix = "" if port == default_port else f":{port}"
        normalized = f"{parsed.scheme}://{display_host}{port_suffix}{path_prefix}"
        return cls(normalized, parsed.scheme, host, port, path_prefix, is_ip_literal, is_loopback)

    def allows_path(self, request_path: str) -> bool:
        if self.path_prefix == "/":
            return request_path.startswith("/")
        return request_path == self.path_prefix or request_path.startswith(self.path_prefix + "/")
