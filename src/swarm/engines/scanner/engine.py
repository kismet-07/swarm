"""Bounded, GET-only website discovery scanner.

This first active scanner performs same-scope HTML crawling and passive
security-header checks. It never submits forms, mutates state, follows redirects,
or tests injection payloads. Same-scope redirects are manually revalidated;
query-bearing redirect candidates are skipped. Every request is checked against
ScannerTarget and uses a DNS-pinned socket.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

from swarm.config import Settings
from swarm.engines.discovery import (
    parse_html_document,
    parse_javascript_endpoints,
    parse_robots_txt,
    parse_sitemap_xml,
)
from swarm.security.scanner_scope import ScannerTarget
from swarm.security.scope import ScopeViolation

_MAX_PAGES = 250
_MAX_DEPTH = 5
_MAX_LINKS_PER_PAGE = 1000
_MAX_QUEUED_URLS = 5000
_MAX_SCRIPT_FETCHES = 100
_MAX_URL_LENGTH = 2048
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HTTP Strict-Transport-Security header", "medium"),
    "content-security-policy": ("Missing Content-Security-Policy header", "medium"),
    "x-content-type-options": ("Missing X-Content-Type-Options header", "low"),
    "referrer-policy": ("Missing Referrer-Policy header", "low"),
    "permissions-policy": ("Missing Permissions-Policy header", "low"),
}


@dataclass(frozen=True, slots=True)
class ScannerObservation:
    url: str
    status_code: int
    duration_ms: int
    response_bytes: int
    body_sha256: str
    content_type: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True, slots=True)
class ScannerFinding:
    vulnerability_type: str
    title: str
    severity: str
    confidence: int
    endpoint: str
    parameter: str
    summary: str


@dataclass(frozen=True, slots=True)
class ScannerResult:
    target_url: str
    observations: tuple[ScannerObservation, ...]
    findings: tuple[ScannerFinding, ...]
    discovered_urls: tuple[str, ...]
    skipped_out_of_scope: int


def _resolve_pinned_ip(target: ScannerTarget) -> str:
    if target.is_ip_literal:
        return target.host
    try:
        records = socket.getaddrinfo(
            target.host, target.port, family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise ScopeViolation("Target DNS resolution failed.") from exc
    addresses: list[str] = []
    for record in records:
        raw = record[4][0]
        if "%" in raw:
            raise ScopeViolation("Scoped DNS addresses are not permitted.")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ScopeViolation("DNS returned an invalid address.") from exc
        if target.is_loopback:
            if not address.is_loopback:
                raise ScopeViolation("Loopback target resolved outside loopback.")
        elif not address.is_global or address.is_multicast or address.is_unspecified:
            raise ScopeViolation("Target DNS resolved to a non-public address; request blocked.")
        value = address.compressed
        if value not in addresses:
            addresses.append(value)
    if not addresses:
        raise ScopeViolation("Target DNS returned no usable addresses.")
    return addresses[0]


def _request_url(target: ScannerTarget, url: str) -> tuple[str, str]:
    if not isinstance(url, str) or len(url) > _MAX_URL_LENGTH:
        raise ScopeViolation("Discovered URL is empty or too long.")
    try:
        parts = urlsplit(url)
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeViolation("Discovered URL is malformed.") from exc
    host = parts.hostname
    if (
        parts.scheme != target.scheme or host is None
        or host.lower() != target.host.lower() or port != target.port
        or parts.username is not None or parts.password is not None
        or parts.fragment
    ):
        raise ScopeViolation("Discovered URL is outside the exact authorized host and port.")
    path = parts.path or "/"
    if (not path.isascii() or re.search(r"%(?![0-9a-fA-F]{2})", path)
            or re.search(r"%(?:2e|2f|5c|00)", path, re.I)
            or any(segment in {".", ".."} for segment in path.split("/"))):
        raise ScopeViolation("Discovered path contains ambiguous or encoded traversal characters.")
    if not target.allows_path(path):
        raise ScopeViolation("Discovered URL is outside the authorized path prefix.")
    request_target = path
    if parts.query:
        request_target += "?" + parts.query
    if len(request_target) > _MAX_URL_LENGTH:
        raise ScopeViolation("Discovered request target is too long.")
    return request_target, path


def validate_cookie_header(value: str | None) -> str:
    """Validate a user-supplied Cookie header without persisting or logging it."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Cookie header is invalid or exceeds 4096 characters.")
    if not value.isascii() or any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
        raise ValueError("Cookie header contains invalid control or non-ASCII characters.")
    pair = r"[A-Za-z0-9!#$%&'*+.^_|~-]+=[^\s;,\x00-\x1f\x7f]+"
    if not re.fullmatch(pair + r"(?:;\s*" + pair + r")*", value):
        raise ValueError("Enter cookies as name=value pairs separated by semicolons.")
    return value


def _fetch(
    target: ScannerTarget, url: str, settings: Settings, cookie_header: str = ""
) -> ScannerObservation:
    request_target, _path = _request_url(target, url)
    pinned_ip = _resolve_pinned_ip(target)
    started = time.monotonic()
    raw_socket: socket.socket | None = None
    tls_socket: ssl.SSLSocket | None = None
    response: http.client.HTTPResponse | None = None
    try:
        raw_socket = socket.create_connection((pinned_ip, target.port), timeout=settings.http_timeout_seconds)
        if target.scheme == "https":
            tls_socket = ssl.create_default_context().wrap_socket(raw_socket, server_hostname=target.host)
            connection_socket = tls_socket
        else:
            connection_socket = raw_socket
        host_header = f"[{target.host}]" if ":" in target.host else target.host
        default_port = 443 if target.scheme == "https" else 80
        if target.port != default_port:
            host_header += f":{target.port}"
        request = (
            f"GET {request_target} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: SWARM-WebsiteScanner/0.1\r\n"
            "Accept: text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5\r\n"
            "Accept-Encoding: identity\r\n"
            + (f"Cookie: {cookie_header}\r\n" if cookie_header else "")
            + "Connection: close\r\n\r\n"
        ).encode("ascii")
        connection_socket.sendall(request)
        response = http.client.HTTPResponse(connection_socket)
        response.begin()
        body = response.read(settings.max_response_bytes + 1)
        if len(body) > settings.max_response_bytes:
            body = body[:settings.max_response_bytes]
        headers = tuple((name.lower(), value[:2048]) for name, value in response.getheaders()[:100])
        content_type = response.getheader("Content-Type", "")[:256]
        elapsed = round((time.monotonic() - started) * 1000)
        return ScannerObservation(
            url=url, status_code=response.status, duration_ms=elapsed,
            response_bytes=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
            content_type=content_type, headers=headers, body=body,
        )
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Scanner HTTP request failed: {type(exc).__name__}.") from exc
    finally:
        if response is not None:
            response.close()
        if tls_socket is not None:
            tls_socket.close()
        elif raw_socket is not None:
            raw_socket.close()


def run_website_scan(
    settings: Settings,
    target: ScannerTarget,
    *,
    max_pages: int = _MAX_PAGES,
    progress_callback=None,
    request_callback=None,
    cookie_header: str | None = None,
) -> ScannerResult:
    """Crawl same-scope HTML pages with bounded GET-only requests."""
    cookie_header = validate_cookie_header(cookie_header)
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= _MAX_PAGES:
        raise ValueError(f"max_pages must be between 1 and {_MAX_PAGES}")
    queue: deque[tuple[str, int]] = deque([(target.target_url, 0)])
    queued = {target.target_url}
    script_urls: set[str] = set()
    discovery_seeds: list[str] = []
    skipped_discovery = 0

    # Bootstrap standard discovery files only when they fall inside the exact
    # configured path scope. Robots rules are metadata, never authorization.
    for well_known in ("/robots.txt", "/sitemap.xml"):
        candidate = urlunsplit((target.scheme, target.netloc, well_known, "", ""))
        try:
            _request_url(target, candidate)
        except ScopeViolation:
            continue
        discovery_seeds.append(candidate)
    visited: set[str] = set()
    observations: list[ScannerObservation] = []
    findings: dict[tuple[str, str], ScannerFinding] = {}
    skipped = 0

    # Discovery bootstrap files are processed before ordinary page crawling.
    for seed in discovery_seeds:
        if len(observations) >= max_pages:
            break
        if request_callback is not None:
            request_callback(seed)
        try:
            observation = _fetch(target, seed, settings, cookie_header)
        except RuntimeError:
            skipped_discovery += 1
            continue
        observations.append(observation)
        media = observation.content_type.split(";", 1)[0].strip().lower()
        if seed.endswith("/robots.txt") and media in {"text/plain", "application/octet-stream"}:
            try:
                robots = parse_robots_txt(observation.body.decode("utf-8", errors="replace"), seed)
                for sitemap_url in robots.sitemaps:
                    try:
                        _request_url(target, sitemap_url)
                    except ScopeViolation:
                        skipped_discovery += 1
                        continue
                    if sitemap_url not in queued and len(queued) < _MAX_QUEUED_URLS:
                        queued.add(sitemap_url)
                        queue.append((sitemap_url, 0))
            except (TypeError, ValueError):
                pass
        elif seed.endswith("/sitemap.xml") and media in {"application/xml", "text/xml", "application/octet-stream"}:
            try:
                sitemap = parse_sitemap_xml(observation.body.decode("utf-8", errors="replace"), seed)
                for location in sitemap.locations:
                    try:
                        _request_url(target, location)
                    except ScopeViolation:
                        skipped_discovery += 1
                        continue
                    if location not in queued and len(queued) < _MAX_QUEUED_URLS:
                        queued.add(location)
                        queue.append((location, 0))
            except (TypeError, ValueError):
                pass

    while queue and len(observations) < max_pages:
        url, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        if request_callback is not None:
            request_callback(url)
        observation = _fetch(target, url, settings, cookie_header)
        observations.append(observation)
        if progress_callback is not None:
            progress_callback(len(observations), max_pages, url, observation.status_code)
        response_headers = {name: value for name, value in observation.headers}
        for header, (title, severity) in _SECURITY_HEADERS.items():
            if header == "strict-transport-security" and target.scheme != "https":
                continue
            if header not in response_headers:
                key = (url, header)
                findings[key] = ScannerFinding(
                    vulnerability_type="security_misconfiguration",
                    title=title,
                    severity=severity,
                    confidence=95,
                    endpoint=url,
                    parameter="",
                    summary=f"The response from {urlsplit(url).netloc} did not include {header}.",
                )

        if observation.status_code in _REDIRECT_STATUSES:
            location = response_headers.get("location")
            if location and len(location) <= _MAX_URL_LENGTH:
                redirected = urljoin(url, location)
                redirect_parts = urlsplit(redirected)
                # A query-bearing redirect is not converted into a different,
                # query-free endpoint. Parameter handling belongs to a later
                # dedicated engine, so skip this redirect candidate entirely.
                if redirect_parts.query:
                    skipped += 1
                    continue
                redirected = urlunsplit((redirect_parts.scheme, redirect_parts.netloc, redirect_parts.path, "", ""))
                try:
                    _request_url(target, redirected)
                except ScopeViolation:
                    skipped += 1
                else:
                    if redirected not in queued and len(queued) < 500:
                        queued.add(redirected)
                        queue.appendleft((redirected, depth))
            continue
        if depth >= _MAX_DEPTH:
            continue
        media_type = observation.content_type.split(";", 1)[0].strip().lower()
        decoded_body = observation.body.decode("utf-8", errors="replace")
        if media_type in {"application/javascript", "text/javascript", "application/x-javascript"} or urlsplit(url).path.lower().endswith(".js"):
            try:
                js_candidates = parse_javascript_endpoints(decoded_body, url)
            except (TypeError, ValueError):
                continue
            for js_candidate in js_candidates:
                try:
                    _request_url(target, js_candidate.url)
                except ScopeViolation:
                    skipped += 1
                    continue
                # Only GET endpoints are fetched. Mutating methods are discovered
                # but never invoked by the crawler.
                if js_candidate.method == "GET" and js_candidate.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                    queued.add(js_candidate.url)
                    queue.append((js_candidate.url, depth + 1))
            continue
        if media_type not in {"text/html", "application/xhtml+xml"}:
            continue
        try:
            document = parse_html_document(decoded_body, url)
        except (TypeError, ValueError):
            continue
        # Discover static JavaScript endpoints and same-scope script resources.
        script_refs = re.findall(
            r"""<script\\b[^>]*\\bsrc\\s*=\\s*['"]([^'"]{1,2048})['"]""",
            observation.body.decode("utf-8", errors="replace"),
            flags=re.IGNORECASE,
        )
        for raw_script in script_refs[:_MAX_SCRIPT_FETCHES]:
            script_url = urljoin(url, raw_script)
            try:
                _request_url(target, script_url)
            except ScopeViolation:
                skipped += 1
                continue
            if script_url not in queued and len(queued) < _MAX_QUEUED_URLS:
                queued.add(script_url)
                queue.append((script_url, depth + 1))

        for candidate in document.forms:
            # GET forms are safe to discover and crawl; POST forms are recorded
            # as candidates but never submitted by this passive discovery stage.
            if candidate.method == "GET":
                try:
                    _request_url(target, candidate.url)
                except ScopeViolation:
                    skipped += 1
                    continue
                if candidate.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                    queued.add(candidate.url)
                    queue.append((candidate.url, depth + 1))

        for candidate in document.links[:_MAX_LINKS_PER_PAGE]:
            candidate_parts = urlsplit(candidate.url)
            # Do not replay query-string values or silently turn a parameterized
            # URL into a different path-only endpoint. Query handling belongs
            # to the dedicated SQLi/XSS engines.
            if candidate_parts.query:
                skipped += 1
                continue
            safe_url = urlunsplit((candidate_parts.scheme, candidate_parts.netloc, candidate_parts.path, "", ""))
            try:
                _request_url(target, safe_url)
            except ScopeViolation:
                skipped += 1
                continue
            if safe_url not in queued and len(queued) < _MAX_QUEUED_URLS:
                queued.add(safe_url)
                queue.append((safe_url, depth + 1))

    return ScannerResult(
        target_url=target.target_url,
        observations=tuple(observations),
        findings=tuple(findings.values()),
        discovered_urls=tuple(sorted(visited)),
        skipped_out_of_scope=skipped + skipped_discovery,
    )
