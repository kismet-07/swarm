"""Passive HTML endpoint and form inventory.

This module parses caller-supplied HTML only. It performs no network requests,
does not execute JavaScript, and never submits forms. Extracted URLs are
untrusted candidates and must pass centralized authorization/scope checks
before any future engine schedules a request.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import heapq
import ipaddress
import re
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit


_MAX_HTML_CHARS = 2 * 1024 * 1024
_MAX_URL_CHARS = 8192
_MAX_LINKS = 5000
_MAX_FORMS = 500
_MAX_FORM_PARAMETERS = 1000
_MAX_QUERY_PARAMETERS = 256
_MAX_JAVASCRIPT_CHARS = 2 * 1024 * 1024
_MAX_JAVASCRIPT_ENDPOINTS = 2000


@dataclass(frozen=True, slots=True)
class ParameterCandidate:
    """A named parameter observed in a URL or HTML form."""

    name: str
    location: str
    input_type: str


@dataclass(frozen=True, slots=True)
class EndpointCandidate:
    """An endpoint reference extracted from a document."""

    url: str
    method: str
    source: str
    parameters: tuple[ParameterCandidate, ...] = ()


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    """Immutable passive discovery output for one HTML document."""

    document_url: str
    links: tuple[EndpointCandidate, ...]
    forms: tuple[EndpointCandidate, ...]

    @property
    def endpoints(self) -> tuple[EndpointCandidate, ...]:
        """Return links and forms in their document discovery order."""
        return self.links + self.forms


def _normalize_http_url(value: str, *, base_url: str | None = None) -> str | None:
    """Resolve and normalize an HTTP(S) URL, rejecting ambiguous inputs."""
    candidate = value.strip()
    if (not candidate or len(candidate) > _MAX_URL_CHARS
            or any(char.isspace() or ord(char) < 0x20 for char in candidate)
            or "\\" in candidate):
        return None

    try:
        resolved = urljoin(base_url, candidate) if base_url else candidate
        parts = urlsplit(resolved)
        if parts.scheme.lower() not in {"http", "https"}:
            return None
        if not parts.hostname or parts.username is not None or parts.password is not None:
            return None
        # Accessing .port validates malformed and out-of-range ports.
        port = parts.port
        raw_hostname = parts.hostname
        if "%" in raw_hostname:
            return None
        try:
            address = ipaddress.ip_address(raw_hostname)
            hostname = address.compressed
            netloc = f"[{hostname}]" if address.version == 6 else hostname
        except ValueError:
            hostname = raw_hostname.encode("idna").decode("ascii").lower()
            if not hostname:
                return None
            netloc = hostname
        if port is not None:
            netloc = f"{netloc}:{port}"
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    except (UnicodeError, ValueError):
        return None


def _query_parameters(url: str) -> tuple[ParameterCandidate, ...]:
    parts = urlsplit(url)
    seen: set[str] = set()
    parameters: list[ParameterCandidate] = []
    query_parts = parts.query.split("&")[:_MAX_QUERY_PARAMETERS]
    for name, _value in parse_qsl("&".join(query_parts), keep_blank_values=True):
        if name and name not in seen:
            seen.add(name)
            parameters.append(ParameterCandidate(name, "query", "url"))
    return tuple(parameters)


@dataclass(slots=True)
class _FormBuilder:
    action: str
    method: str
    parameters: list[ParameterCandidate]


class _DocumentParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.raw_links: list[str] = []
        self.raw_forms: list[tuple[str, str, tuple[ParameterCandidate, ...]]] = []
        self.base_href: str | None = None
        self._form: _FormBuilder | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value for key, value in attrs}
        if tag == "base" and self.base_href is None:
            self.base_href = attributes.get("href")
        elif tag in {"a", "area"}:
            href = attributes.get("href")
            if href and len(self.raw_links) < _MAX_LINKS:
                self.raw_links.append(href)
        elif tag == "form":
            if self._form is None and len(self.raw_forms) < _MAX_FORMS:
                method = (attributes.get("method") or "get").strip().lower()
                if method != "dialog":
                    if method not in {"get", "post"}:
                        method = "get"
                    self._form = _FormBuilder(
                        action=attributes.get("action") or "",
                        method=method.upper(),
                        parameters=[],
                    )
        elif tag in {"input", "select", "textarea"} and self._form is not None:
            name = (attributes.get("name") or "").strip()
            if not name or "disabled" in attributes:
                return
            input_type = (attributes.get("type") or ("select" if tag == "select" else "textarea" if tag == "textarea" else "text")).strip().lower()
            if tag == "input" and input_type in {"submit", "button", "image", "reset"}:
                return
            location = "query" if self._form.method == "GET" else "body"
            if len(self._form.parameters) < _MAX_FORM_PARAMETERS:
                self._form.parameters.append(ParameterCandidate(name, location, input_type))

    def _finish_form(self) -> None:
        if self._form is not None:
            self.raw_forms.append(
                (self._form.action, self._form.method, tuple(self._form.parameters))
            )
            self._form = None

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._finish_form()


def parse_html_document(html: str, document_url: str) -> DiscoveryResult:
    """Extract links, forms, and parameter names without making network calls.

    Only HTTP(S) URL candidates are returned. External-origin URLs may appear
    in the inventory; callers must enforce the active target scope before use.
    Field values are deliberately not retained, including hidden/password
    values, to avoid collecting credentials or submitted personal data.
    """
    if not isinstance(html, str):
        raise TypeError("html must be a string")
    if not isinstance(document_url, str):
        raise TypeError("document_url must be a string")

    if len(html) > _MAX_HTML_CHARS:
        raise ValueError(f"html exceeds the {_MAX_HTML_CHARS}-character parsing limit")

    normalized_document_url = _normalize_http_url(document_url)
    if normalized_document_url is None:
        raise ValueError("document_url must be a valid absolute HTTP(S) URL")

    parser = _DocumentParser()
    parser.feed(html)
    parser.close()
    parser._finish_form()

    effective_base = normalized_document_url
    if parser.base_href:
        normalized_base = _normalize_http_url(
            parser.base_href, base_url=normalized_document_url
        )
        if normalized_base is not None:
            effective_base = normalized_base

    links: list[EndpointCandidate] = []
    seen_links: set[str] = set()
    for raw_href in parser.raw_links:
        url = _normalize_http_url(raw_href, base_url=effective_base)
        if url is None or url in seen_links:
            continue
        seen_links.add(url)
        links.append(EndpointCandidate(url, "GET", "link", _query_parameters(url)))

    forms: list[EndpointCandidate] = []
    for raw_action, method, parameters in parser.raw_forms:
        action = _normalize_http_url(raw_action or normalized_document_url, base_url=effective_base)
        if action is None:
            continue
        merged_parameters = list(_query_parameters(action))
        known = {(item.name, item.location) for item in merged_parameters}
        for parameter in parameters:
            key = (parameter.name, parameter.location)
            if key not in known:
                known.add(key)
                merged_parameters.append(parameter)
        forms.append(
            EndpointCandidate(action, method, "form", tuple(merged_parameters))
        )

    return DiscoveryResult(normalized_document_url, tuple(links), tuple(forms))



# These deliberately recognize only direct, quoted URL arguments. Dynamic
# expressions and template literals are skipped rather than guessed.
_JS_ENDPOINT_PATTERNS = (
    (
        "GET",
        re.compile(
            r"""\bfetch\s*\(\s*(?P<quote>['"])(?P<url>[^'"\\\r\n]{1,8192})(?P=quote)(?:\s*,\s*\{[^}]{0,512}?\bmethod\s*:\s*(?P<fetch_method_quote>['"])(?P<fetch_method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?P=fetch_method_quote))?""",
            re.IGNORECASE,
        ),
    ),
    (
        None,
        re.compile(
            r"""\baxios\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)\s*\(\s*(?P<quote>['"])(?P<url>[^'"\\\r\n]{1,8192})(?P=quote)""",
            re.IGNORECASE,
        ),
    ),
    (
        None,
        re.compile(
            r"""\.\s*open\s*\(\s*(?P<method_quote>['"])(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?P=method_quote)\s*,\s*(?P<quote>['"])(?P<url>[^'"\\\r\n]{1,8192})(?P=quote)""",
            re.IGNORECASE,
        ),
    ),
)


def parse_javascript_endpoints(
    source: str, script_url: str
) -> tuple[EndpointCandidate, ...]:
    """Extract statically declared HTTP endpoint candidates from supplied JS.

    This is a bounded heuristic parser, not a JavaScript interpreter. It
    recognizes direct quoted arguments to fetch(), axios HTTP methods, and
    XMLHttpRequest.open(). Dynamic expressions and template literals are
    intentionally ignored. No code is executed and no network request occurs.
    Returned URLs remain untrusted and require central scope authorization.
    """
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if not isinstance(script_url, str):
        raise TypeError("script_url must be a string")
    if len(source) > _MAX_JAVASCRIPT_CHARS:
        raise ValueError(
            f"source exceeds the {_MAX_JAVASCRIPT_CHARS}-character parsing limit"
        )

    normalized_script_url = _normalize_http_url(script_url)
    if normalized_script_url is None:
        raise ValueError("script_url must be a valid absolute HTTP(S) URL")

    match_iterators = (
        (
            (match.start(), fixed_method, match)
            for match in pattern.finditer(source)
        )
        for fixed_method, pattern in _JS_ENDPOINT_PATTERNS
    )

    candidates: list[EndpointCandidate] = []
    seen: set[tuple[str, str]] = set()
    for _position, fixed_method, match in heapq.merge(
        *match_iterators, key=lambda item: item[0]
    ):
        raw_url = match.group("url")
        url = _normalize_http_url(raw_url, base_url=normalized_script_url)
        if url is None:
            continue
        method = (
            match.groupdict().get("fetch_method")
            or fixed_method
            or match.groupdict().get("method")
            or "GET"
        ).upper()
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            EndpointCandidate(url, method, "javascript", _query_parameters(url))
        )
        if len(candidates) >= _MAX_JAVASCRIPT_ENDPOINTS:
            return tuple(candidates)

    return tuple(candidates)
