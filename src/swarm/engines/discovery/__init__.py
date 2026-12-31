"""Passive document parsers for SWARM's Discovery engine.

This module parses caller-supplied HTML, JavaScript, robots.txt, sitemap XML,
OpenAPI documents, and HAR captures. It performs no network requests, does not
execute JavaScript, and never submits forms. Extracted URLs are untrusted candidates and must pass
centralized authorization/scope checks before any future engine schedules a
request. robots.txt rules are descriptive metadata, not authorization.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import heapq
import ipaddress
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit


_MAX_HTML_CHARS = 2 * 1024 * 1024
_MAX_URL_CHARS = 8192
_MAX_LINKS = 5000
_MAX_FORMS = 500
_MAX_FORM_PARAMETERS = 1000
_MAX_QUERY_PARAMETERS = 256
_MAX_JAVASCRIPT_CHARS = 2 * 1024 * 1024
_MAX_JAVASCRIPT_ENDPOINTS = 2000

_MAX_ROBOTS_CHARS = 512 * 1024
_MAX_ROBOTS_RULES = 10_000
_MAX_SITEMAP_CHARS = 5 * 1024 * 1024
_MAX_SITEMAP_LOCATIONS = 5_000
_MAX_ROBOTS_LINE_CHARS = 8192


@dataclass(frozen=True, slots=True)
class ParameterCandidate:
    """A named parameter observed in a URL or HTML form."""

    name: str
    location: str
    input_type: str
    # Safe, ephemeral form defaults are held only in memory for authorized
    # active form checks. repr/eq intentionally exclude them.
    default_value: str = field(default="", repr=False, compare=False)
    selected: bool = field(default=False, repr=False, compare=False)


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
        self._textarea_index: int | None = None
        self._select_index: int | None = None
        self._option_index: int | None = None
        self._option_chunks: list[str] = []
        self._option_value: str | None = None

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
        elif tag in {"input", "select", "textarea", "button"} and self._form is not None:
            name = (attributes.get("name") or "").strip()
            if not name or "disabled" in attributes:
                return
            input_type = (attributes.get("type") or (
                "submit" if tag == "button" else
                "select" if tag == "select" else
                "textarea" if tag == "textarea" else "text"
            )).strip().lower()
            if input_type in {"button", "reset", "image"}:
                return
            location = "query" if self._form.method == "GET" else "body"
            if input_type in {"checkbox", "radio"} and "checked" not in attributes:
                return
            if len(self._form.parameters) < _MAX_FORM_PARAMETERS:
                value = attributes.get("value") or ""
                if input_type not in {"hidden", "submit", "radio", "checkbox"}:
                    value = ""
                if (input_type == "hidden"
                        and re.search(r"(?i)(pass(?:word)?|secret|token|session|auth|cookie|credential|api[_-]?key)", name)
                        and not re.search(r"(?i)(csrf|_token$)", name)):
                    value = ""
                self._form.parameters.append(ParameterCandidate(
                    name, location, input_type, value[:2048],
                    "checked" in attributes,
                ))
                index = len(self._form.parameters) - 1
                if tag == "textarea":
                    self._textarea_index = index
                elif tag == "select":
                    self._select_index = index
                    self._option_index = None
                    self._option_chunks = []
        elif tag == "option" and self._form is not None and self._select_index is not None:
            self._option_index = self._select_index
            self._option_chunks = []
            self._option_value = attributes.get("value")

    def _finish_form(self) -> None:
        if self._form is not None:
            self.raw_forms.append(
                (self._form.action, self._form.method, tuple(self._form.parameters))
            )
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._form is None:
            return
        if self._textarea_index is not None:
            item = self._form.parameters[self._textarea_index]
            self._form.parameters[self._textarea_index] = ParameterCandidate(
                item.name, item.location, item.input_type,
                "", item.selected,
            )
        elif self._option_index is not None:
            self._option_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "textarea":
            self._textarea_index = None
        elif tag == "option" and self._form is not None and self._option_index is not None:
            item = self._form.parameters[self._option_index]
            if item.selected or not item.default_value:
                value = self._option_value if self._option_value is not None else "".join(self._option_chunks).strip()
                self._form.parameters[self._option_index] = ParameterCandidate(
                    item.name, item.location, item.input_type, value[:2048], item.selected,
                )
            self._option_index = None
            self._option_chunks = []
            self._option_value = None
        elif tag == "select":
            self._select_index = None
            self._option_index = None
        elif tag == "form":
            self._finish_form()


def parse_html_document(html: str, document_url: str) -> DiscoveryResult:
    """Extract links, forms, and parameter names without making network calls.

    Only HTTP(S) URL candidates are returned. External-origin URLs may appear
    in the inventory; callers must enforce the active target scope before use.
    User-entered values and credentials are not retained. A small set of safe,
    noncredential hidden, CSRF, select, and submit defaults is held ephemerally for authorized
    POST form checks; these fields are excluded from repr and equality and
    are never included in discovery inventories or persistence.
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


@dataclass(frozen=True, slots=True)
class RobotsRule:
    """One Allow/Disallow rule associated with a robots.txt user-agent group."""

    user_agents: tuple[str, ...]
    directive: str
    path_pattern: str


@dataclass(frozen=True, slots=True)
class RobotsGroup:
    """Rules declared for one or more consecutive user-agent records."""

    user_agents: tuple[str, ...]
    rules: tuple[RobotsRule, ...]


@dataclass(frozen=True, slots=True)
class RobotsResult:
    """Passive robots.txt metadata; rules do not grant scan authorization."""

    robots_url: str
    sitemaps: tuple[str, ...]
    groups: tuple[RobotsGroup, ...]


@dataclass(frozen=True, slots=True)
class SitemapResult:
    """Locations extracted from a sitemap URL set or sitemap index."""

    sitemap_url: str
    sitemap_type: str
    locations: tuple[str, ...]


def parse_robots_txt(source: str, robots_url: str) -> RobotsResult:
    """Parse caller-supplied robots.txt text without fetching or crawling.

    Sitemap declarations must be absolute HTTP(S) URLs. Allow/Disallow values
    are retained as path patterns and are not interpreted as authorization.
    """
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if not isinstance(robots_url, str):
        raise TypeError("robots_url must be a string")
    if len(source) > _MAX_ROBOTS_CHARS:
        raise ValueError(
            f"source exceeds the {_MAX_ROBOTS_CHARS}-character parsing limit"
        )

    normalized_robots_url = _normalize_http_url(robots_url)
    if normalized_robots_url is None:
        raise ValueError("robots_url must be a valid absolute HTTP(S) URL")

    sitemap_urls: list[str] = []
    seen_sitemaps: set[str] = set()
    groups: list[RobotsGroup] = []
    agents: list[str] = []
    rules: list[RobotsRule] = []
    total_rules = 0

    def finish_group() -> None:
        nonlocal agents, rules
        if agents:
            immutable_agents = tuple(dict.fromkeys(agents))
            if rules:
                groups.append(RobotsGroup(immutable_agents, tuple(rules)))
        agents = []
        rules = []

    for raw_line in source.splitlines():
        if len(raw_line) > _MAX_ROBOTS_LINE_CHARS:
            continue
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            if agents or rules:
                finish_group()
            continue
        if ":" not in line:
            continue

        field, value = (part.strip() for part in line.split(":", 1))
        directive = field.casefold()
        if directive == "sitemap":
            normalized = _normalize_http_url(value)
            if normalized is not None and normalized not in seen_sitemaps:
                seen_sitemaps.add(normalized)
                sitemap_urls.append(normalized)
            continue

        if directive == "user-agent":
            if not value:
                continue
            if rules:
                finish_group()
            if len(agents) < 100:
                normalized_agent = value[:256].casefold()
                if normalized_agent not in agents:
                    agents.append(normalized_agent)
            continue

        if directive in {"allow", "disallow"} and agents and value:
            if not value.startswith(("/", "*")):
                continue
            if total_rules >= _MAX_ROBOTS_RULES:
                continue
            rule = RobotsRule(tuple(dict.fromkeys(agents)), directive, value)
            rules.append(rule)
            total_rules += 1

    finish_group()
    return RobotsResult(
        normalized_robots_url,
        tuple(sitemap_urls),
        tuple(groups),
    )


def _xml_local_name(tag: str) -> str:
    """Return an XML element's local name, ignoring an optional namespace."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_sitemap_xml(source: str, sitemap_url: str) -> SitemapResult:
    """Parse supplied sitemap XML without fetching referenced locations.

    Supports the standard urlset and sitemapindex root elements.
    DTD/entity declarations are rejected. Only absolute HTTP(S) loc values
    are retained; malformed or unsupported location values are skipped.
    """
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if not isinstance(sitemap_url, str):
        raise TypeError("sitemap_url must be a string")
    if len(source) > _MAX_SITEMAP_CHARS:
        raise ValueError(
            f"source exceeds the {_MAX_SITEMAP_CHARS}-character parsing limit"
        )

    normalized_sitemap_url = _normalize_http_url(sitemap_url)
    if normalized_sitemap_url is None:
        raise ValueError("sitemap_url must be a valid absolute HTTP(S) URL")

    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", source, flags=re.IGNORECASE):
        raise ValueError("DTD and entity declarations are not permitted")

    try:
        root = ET.fromstring(source)
    except ET.ParseError as exc:
        raise ValueError("source is not well-formed sitemap XML") from exc

    root_name = _xml_local_name(root.tag).casefold()
    if root_name == "urlset":
        entry_name = "url"
        sitemap_type = "urlset"
    elif root_name == "sitemapindex":
        entry_name = "sitemap"
        sitemap_type = "sitemapindex"
    else:
        raise ValueError("XML root must be urlset or sitemapindex")

    locations: list[str] = []
    seen_locations: set[str] = set()
    for entry in root:
        if _xml_local_name(entry.tag).casefold() != entry_name:
            continue
        raw_location: str | None = None
        for child in entry:
            if _xml_local_name(child.tag).casefold() == "loc":
                raw_location = child.text
                break
        if not raw_location:
            continue
        normalized = _normalize_http_url(raw_location.strip())
        if normalized is None or normalized in seen_locations:
            continue
        seen_locations.add(normalized)
        locations.append(normalized)
        if len(locations) >= _MAX_SITEMAP_LOCATIONS:
            break

    return SitemapResult(
        normalized_sitemap_url,
        sitemap_type,
        tuple(locations),
    )


# OpenAPI parsing is isolated in its own module to keep the document parser
# independent from the HTML/JavaScript/robots/sitemap parser implementation.
# HAR parsing is isolated to keep captured traffic values out of discovery results.
from .har import (  # noqa: E402
    HarEntryCandidate,
    HarParameterCandidate,
    HarResult,
    parse_har_document,
)


from .inventory import (  # noqa: E402
    DiscoveryInventory,
    InventoryEndpoint,
    InventoryParameter,
    build_discovery_inventory,
)


from .openapi import (  # noqa: E402
    OpenAPIParameter,
    OpenAPIOperationCandidate,
    OpenAPIResult,
    OpenAPISecurityRequirement,
    OpenAPISecurityScheme,
    OpenAPISecuritySchemeRequirement,
    parse_openapi_document,
)
