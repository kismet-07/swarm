"""Canonical, offline inventory aggregation for passive Discovery inputs.

This module merges parser output only. It performs no network requests,
authorization decisions, URL scheduling, or database writes. Every absolute
URL and OpenAPI path template remains untrusted metadata.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import DiscoveryResult, EndpointCandidate, SitemapResult
from .har import HarResult
from .openapi import OpenAPIResult


_MAX_INVENTORY_ENDPOINTS = 20_000
_MAX_PARAMETERS_PER_ENDPOINT = 512
_MAX_PARAMETER_NAME_CHARS = 256
_MAX_URL_CHARS = 8_192
_HTTP_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


@dataclass(frozen=True, slots=True)
class InventoryParameter:
    """A parameter name and location, never a captured parameter value."""

    name: str
    location: str
    input_type: str | None = None
    required: bool = False
    schema_type: str | None = None


@dataclass(frozen=True, slots=True)
class InventoryEndpoint:
    """A deduplicated endpoint candidate with source provenance."""

    method: str
    url: str
    url_kind: str
    sources: tuple[str, ...]
    parameters: tuple[InventoryParameter, ...]
    request_content_types: tuple[str, ...]
    servers: tuple[str, ...]
    operation_ids: tuple[str, ...]
    request_header_names: tuple[str, ...]
    cookie_names: tuple[str, ...]
    response_statuses: tuple[int, ...]
    security_alternatives: tuple[tuple[tuple[str, tuple[str, ...]], ...], ...]


@dataclass(frozen=True, slots=True)
class DiscoveryInventory:
    """Immutable merged inventory with a count of rejected candidates."""

    endpoints: tuple[InventoryEndpoint, ...]
    skipped_candidates: int


@dataclass(slots=True)
class _MutableEndpoint:
    method: str
    url: str
    url_kind: str
    sources: list[str] = field(default_factory=list)
    parameters: list[InventoryParameter] = field(default_factory=list)
    request_content_types: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    operation_ids: list[str] = field(default_factory=list)
    request_header_names: list[str] = field(default_factory=list)
    cookie_names: list[str] = field(default_factory=list)
    response_statuses: list[int] = field(default_factory=list)
    security_alternatives: list[tuple[tuple[str, tuple[str, ...]], ...]] = field(default_factory=list)

    def add_unique(self, field_name: str, value: object) -> None:
        values = getattr(self, field_name)
        if value not in values:
            values.append(value)

    def add_parameter(self, parameter: InventoryParameter) -> None:
        if (not isinstance(parameter.name, str) or not parameter.name
                or len(parameter.name) > _MAX_PARAMETER_NAME_CHARS
                or any(ord(char) < 0x20 or ord(char) == 0x7F for char in parameter.name)
                or not isinstance(parameter.location, str)
                or parameter.location not in {"path", "query", "header", "cookie", "body"}):
            return
        try:
            parameter.name.encode("utf-8")
        except UnicodeEncodeError:
            return
        identity = (parameter.name, parameter.location)
        for index, existing in enumerate(self.parameters):
            if (existing.name, existing.location) == identity:
                # Prefer the richer schema metadata without losing an earlier
                # input type or marking a parameter required without evidence.
                self.parameters[index] = InventoryParameter(
                    name=existing.name,
                    location=existing.location,
                    input_type=existing.input_type or parameter.input_type,
                    required=existing.required or parameter.required,
                    schema_type=existing.schema_type or parameter.schema_type,
                )
                return
        if len(self.parameters) < _MAX_PARAMETERS_PER_ENDPOINT:
            self.parameters.append(parameter)


def _canonical_absolute_url(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > _MAX_URL_CHARS:
        return None
    if any(ord(char) < 0x20 or char.isspace() for char in value) or "\\" in value:
        return None
    try:
        value.encode("utf-8")
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.hostname or parts.netloc.endswith(":"):
            return None
        if (parts.username is not None or parts.password is not None
                or "%" in parts.hostname or parts.hostname.endswith(".")):
            return None
        port = parts.port
        if port == 0:
            return None
        try:
            address = ipaddress.ip_address(parts.hostname)
            host = address.compressed
            netloc = f"[{host}]" if address.version == 6 else host
        except ValueError:
            host = parts.hostname.encode("idna").decode("ascii").lower()
            labels = host.split(".")
            label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
            if not host or any(not label_pattern.fullmatch(label) for label in labels):
                return None
            netloc = host
        if port is not None and port != (443 if scheme == "https" else 80):
            netloc = f"{netloc}:{port}"
        query_pairs = parse_qsl(
            parts.query,
            keep_blank_values=True,
            max_num_fields=_MAX_PARAMETERS_PER_ENDPOINT,
        )
        for name, _value in query_pairs:
            if (not name or len(name) > _MAX_PARAMETER_NAME_CHARS
                    or any(ord(char) < 0x20 or ord(char) == 0x7F for char in name)):
                return None
        safe_query = urlencode([(name, "") for name, _value in query_pairs])
        return urlunsplit((scheme, netloc, parts.path or "/", safe_query, ""))
    except (UnicodeError, ValueError):
        return None


def _valid_path_template(value: object) -> str | None:
    if (not isinstance(value, str) or not value.startswith("/")
            or value.startswith("//") or len(value) > _MAX_URL_CHARS
            or "?" in value or "#" in value or "\\" in value
            or any(ord(char) < 0x20 or char.isspace() for char in value)):
        return None
    return value


def _add_candidate(
    inventory: dict[tuple[str, str, str], _MutableEndpoint],
    *,
    method: object,
    url: object,
    url_kind: str,
    source: str,
) -> _MutableEndpoint | None:
    if not isinstance(method, str) or not method or len(method) > 32:
        return None
    normalized_method = method.upper()
    if not normalized_method.isascii() or not normalized_method.replace("-", "").isalnum():
        return None
    normalized_url = (
        _canonical_absolute_url(url)
        if url_kind == "absolute"
        else _valid_path_template(url)
    )
    if normalized_url is None:
        return None
    # Query-string names are parameter metadata, not endpoint identity.
    # This merges /path?a=1 and /path?b=2 while retaining only blank values.
    parts = urlsplit(normalized_url)
    identity_url = (
        urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if url_kind == "absolute"
        else normalized_url
    )
    key = (url_kind, normalized_method, identity_url)
    endpoint = inventory.get(key)
    if endpoint is None:
        if len(inventory) >= _MAX_INVENTORY_ENDPOINTS:
            return None
        endpoint = _MutableEndpoint(normalized_method, normalized_url, url_kind)
        inventory[key] = endpoint
    if url_kind == "absolute":
        for name, _value in parse_qsl(
            parts.query,
            keep_blank_values=True,
            max_num_fields=_MAX_PARAMETERS_PER_ENDPOINT,
        ):
            endpoint.add_parameter(
                InventoryParameter(name=name, location="query", input_type="url")
            )
    endpoint.add_unique("sources", source)
    return endpoint


def build_discovery_inventory(
    *,
    html_results: tuple[DiscoveryResult, ...] = (),
    javascript_endpoints: tuple[EndpointCandidate, ...] = (),
    sitemap_results: tuple[SitemapResult, ...] = (),
    openapi_results: tuple[OpenAPIResult, ...] = (),
    har_results: tuple[HarResult, ...] = (),
) -> DiscoveryInventory:
    """Merge passive parser results into one deterministic endpoint inventory.

    Duplicate endpoints are merged by URL kind, HTTP method, and normalized
    URL/path. Query values are removed from every absolute URL before storage
    in the inventory. Provenance and parameter names are unioned in source
    order. OpenAPI path templates are kept separate from absolute URLs.
    """
    inventory: dict[tuple[str, str, str], _MutableEndpoint] = {}
    skipped = 0

    def add_endpoint(
        method: object,
        url: object,
        source: str,
        *,
        url_kind: str = "absolute",
        parameters: tuple[InventoryParameter, ...] = (),
        content_types: tuple[str, ...] = (),
        servers: tuple[str, ...] = (),
        operation_id: str | None = None,
        header_names: tuple[str, ...] = (),
        cookie_names: tuple[str, ...] = (),
        response_status: int | None = None,
        security_alternatives: tuple[tuple[tuple[str, tuple[str, ...]], ...], ...] = (),
    ) -> None:
        nonlocal skipped
        endpoint = _add_candidate(
            inventory,
            method=method,
            url=url,
            url_kind=url_kind,
            source=source,
        )
        if endpoint is None:
            skipped += 1
            return
        for parameter in parameters:
            endpoint.add_parameter(parameter)
        for value in content_types:
            endpoint.add_unique("request_content_types", value)
        for value in servers:
            endpoint.add_unique("servers", value)
        if operation_id:
            endpoint.add_unique("operation_ids", operation_id)
        for value in header_names:
            endpoint.add_unique("request_header_names", value)
        for value in cookie_names:
            endpoint.add_unique("cookie_names", value)
        if response_status is not None:
            endpoint.add_unique("response_statuses", response_status)
        for alternative in security_alternatives:
            endpoint.add_unique("security_alternatives", alternative)

    for result in html_results:
        for candidate in result.endpoints:
            parameters = tuple(
                InventoryParameter(item.name, item.location, input_type=item.input_type)
                for item in candidate.parameters
            )
            add_endpoint(candidate.method, candidate.url, candidate.source, parameters=parameters)

    for candidate in javascript_endpoints:
        parameters = tuple(
            InventoryParameter(item.name, item.location, input_type=item.input_type)
            for item in candidate.parameters
        )
        add_endpoint(candidate.method, candidate.url, candidate.source, parameters=parameters)

    for sitemap in sitemap_results:
        for location in sitemap.locations:
            add_endpoint("GET", location, "sitemap")

    for document in openapi_results:
        for operation in document.operations:
            parameters = tuple(
                InventoryParameter(
                    item.name,
                    item.location,
                    required=item.required,
                    schema_type=item.schema_type,
                )
                for item in operation.parameters
            )
            security = tuple(
                tuple(
                    (requirement.scheme_name, requirement.scopes)
                    for requirement in alternative.schemes
                )
                for alternative in operation.security_requirements
            )
            add_endpoint(
                operation.method,
                operation.path,
                "openapi",
                url_kind="path_template",
                parameters=parameters,
                content_types=operation.request_content_types,
                servers=operation.servers or document.servers,
                operation_id=operation.operation_id,
                security_alternatives=security,
            )

    for har in har_results:
        for entry in har.entries:
            parameters = tuple(
                InventoryParameter(item.name, item.location)
                for item in entry.parameters
            )
            add_endpoint(
                entry.method,
                entry.url,
                "har",
                parameters=parameters,
                header_names=entry.request_header_names,
                cookie_names=entry.cookie_names,
                response_status=entry.response_status,
                content_types=(
                    (entry.request_content_type,)
                    if entry.request_content_type else ()
                ),
            )

    endpoints = tuple(
        InventoryEndpoint(
            method=item.method,
            url=item.url,
            url_kind=item.url_kind,
            sources=tuple(item.sources),
            parameters=tuple(item.parameters),
            request_content_types=tuple(item.request_content_types),
            servers=tuple(item.servers),
            operation_ids=tuple(item.operation_ids),
            request_header_names=tuple(item.request_header_names),
            cookie_names=tuple(item.cookie_names),
            response_statuses=tuple(item.response_statuses),
            security_alternatives=tuple(item.security_alternatives),
        )
        for item in inventory.values()
    )
    return DiscoveryInventory(endpoints, skipped)
