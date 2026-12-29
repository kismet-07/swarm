"""Offline, bounded OpenAPI 3.0/3.1 importer.

The importer accepts caller-supplied JSON or YAML only. It never fetches
servers, resolves local or remote $ref values, executes code, or authorizes
requests. All extracted paths and server URLs are untrusted metadata and
must pass SWARM's central authorization and scope checks before use.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode


_MAX_DOCUMENT_CHARS = 2 * 1024 * 1024
_MAX_JSON_YAML_NODES = 100_000
_MAX_DOCUMENT_DEPTH = 64
_MAX_PATHS = 5_000
_MAX_OPERATIONS = 10_000
_MAX_PARAMETERS_PER_OPERATION = 1_000
_MAX_SERVERS = 32
_MAX_SECURITY_SCHEMES = 100
_MAX_SECURITY_REQUIREMENTS = 100
_MAX_MEDIA_TYPES = 100
_MAX_TEXT = 8_192

_HTTP_METHODS = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)
_PARAMETER_LOCATIONS = frozenset({"path", "query", "header", "cookie"})
_SECURITY_TYPES = frozenset({"apiKey", "http", "oauth2", "openIdConnect"})


@dataclass(frozen=True, slots=True)
class OpenAPIParameter:
    name: str
    location: str
    required: bool
    schema_type: str | None


@dataclass(frozen=True, slots=True)
class OpenAPISecurityScheme:
    name: str
    type: str
    scheme: str | None = None
    bearer_format: str | None = None
    parameter_name: str | None = None
    location: str | None = None
    open_id_connect_url: str | None = None
    oauth_flows: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class OpenAPISecuritySchemeRequirement:
    scheme_name: str
    scopes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OpenAPISecurityRequirement:
    """One OpenAPI security alternative; schemes in a group are ANDed."""

    schemes: tuple[OpenAPISecuritySchemeRequirement, ...]


@dataclass(frozen=True, slots=True)
class OpenAPIOperationCandidate:
    """An untrusted path template, not an authorized request URL."""

    path: str
    method: str
    operation_id: str | None
    parameters: tuple[OpenAPIParameter, ...]
    request_content_types: tuple[str, ...]
    servers: tuple[str, ...]
    security_requirements: tuple[OpenAPISecurityRequirement, ...]


@dataclass(frozen=True, slots=True)
class OpenAPIResult:
    document_url: str
    openapi_version: str
    title: str
    api_version: str
    servers: tuple[str, ...]
    security_schemes: tuple[OpenAPISecurityScheme, ...]
    security_requirements: tuple[OpenAPISecurityRequirement, ...]
    operations: tuple[OpenAPIOperationCandidate, ...]


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader with alias, duplicate-key, depth, and node-count limits."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._swarm_node_count = 0
        self._swarm_depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(AliasEvent):
            raise ValueError("YAML aliases are not permitted")
        self._swarm_node_count += 1
        if self._swarm_node_count > _MAX_JSON_YAML_NODES:
            raise ValueError("document exceeds the YAML node limit")
        self._swarm_depth += 1
        if self._swarm_depth > _MAX_DOCUMENT_DEPTH:
            self._swarm_depth -= 1
            raise ValueError("document exceeds the maximum nesting depth")
        try:
            return super().compose_node(parent, index)
        finally:
            self._swarm_depth -= 1

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[str, Any]:
        if not isinstance(node, MappingNode):
            raise ValueError("YAML mappings must use mapping nodes")
        self.flatten_mapping(node)
        result: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ValueError("YAML mapping keys must be strings")
            if key in result:
                raise ValueError(f"duplicate YAML mapping key: {key}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant is not permitted: {value}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _check_tree_bounds(value: Any) -> None:
    count = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        count += 1
        if count > _MAX_JSON_YAML_NODES:
            raise ValueError("document exceeds the node limit")
        if depth > _MAX_DOCUMENT_DEPTH:
            raise ValueError("document exceeds the maximum nesting depth")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _load_document(source: str, document_format: str) -> dict[str, Any]:
    if document_format not in {"auto", "json", "yaml"}:
        raise ValueError("format must be 'auto', 'json', or 'yaml'")

    if document_format in {"auto", "json"}:
        try:
            parsed = json.loads(
                source,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
            _check_tree_bounds(parsed)
            if not isinstance(parsed, dict):
                raise ValueError("OpenAPI document root must be an object")
            return parsed
        except (json.JSONDecodeError, RecursionError) as exc:
            if document_format == "json":
                raise ValueError("source is not valid bounded JSON") from exc

    loader = _BoundedSafeLoader(source)
    try:
        parsed = loader.get_single_data()
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError("source is not valid bounded YAML") from exc
    finally:
        loader.dispose()
    if not isinstance(parsed, dict):
        raise ValueError("OpenAPI document root must be a mapping")
    return parsed


def _mapping(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{context} must be an object with string keys")
    return value


def _text(value: Any, context: str, *, required: bool = False, maximum: int = _MAX_TEXT) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > maximum:
        raise ValueError(f"{context} must be a non-empty string no longer than {maximum} characters")
    return value


def _validate_document_url(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 8192:
        raise ValueError("document_url must be a valid absolute HTTP(S) URL")
    if any(ord(char) < 0x20 or char.isspace() for char in value) or "\\" in value:
        raise ValueError("document_url contains invalid characters")
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError
        if parts.username is not None or parts.password is not None or parts.port == 0:
            raise ValueError
        _ = parts.port
    except ValueError as exc:
        raise ValueError("document_url must be a valid absolute HTTP(S) URL") from exc
    return value


def _validate_server_url(value: Any, document_url: str) -> str:
    server = _text(value, "server URL", required=True, maximum=2048)
    assert server is not None
    if any(ord(char) < 0x20 or char.isspace() for char in server) or "\\" in server:
        raise ValueError("server URL contains invalid characters")
    if server.count("{") != server.count("}") or re.search(r"\{[^{}]*\}", server) is None and "{" in server:
        raise ValueError("server URL contains an invalid template variable")
    probe = re.sub(r"\{[A-Za-z0-9_]+\}", "swarm-variable", server)
    if "{" in probe or "}" in probe:
        raise ValueError("server URL contains an invalid template variable")
    try:
        resolved = urljoin(document_url, probe)
        parts = urlsplit(resolved)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError
        if parts.username is not None or parts.password is not None:
            raise ValueError
        _ = parts.port
        if parts.query or parts.fragment:
            raise ValueError
    except ValueError as exc:
        raise ValueError("server URL must resolve to a credential-free HTTP(S) URL without query or fragment") from exc
    return server


def _parse_servers(value: Any, document_url: str, *, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list) or len(value) > _MAX_SERVERS:
        raise ValueError(f"servers must be a list of at most {_MAX_SERVERS} entries")
    return tuple(dict.fromkeys(_validate_server_url(item.get("url") if isinstance(item, dict) else None, document_url)
                               for item in value))


def _parse_security_requirements(value: Any) -> tuple[OpenAPISecurityRequirement, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > _MAX_SECURITY_REQUIREMENTS:
        raise ValueError("security requirements must be a bounded list")
    result: list[OpenAPISecurityRequirement] = []
    for requirement in value:
        mapping = _mapping(requirement, "security requirement")
        schemes: list[OpenAPISecuritySchemeRequirement] = []
        for name, scopes in mapping.items():
            if not name or len(name) > 256 or not isinstance(scopes, list) or len(scopes) > 256:
                raise ValueError("security requirement contains an invalid scheme or scopes list")
            normalized_scopes = tuple(_text(scope, "security scope", required=True, maximum=512) for scope in scopes)
            schemes.append(OpenAPISecuritySchemeRequirement(name, normalized_scopes))  # type: ignore[arg-type]
        result.append(OpenAPISecurityRequirement(tuple(schemes)))
    return tuple(result)


def _parse_security_schemes(value: Any) -> tuple[OpenAPISecurityScheme, ...]:
    if value is None:
        return ()
    schemes = _mapping(value, "securitySchemes")
    if len(schemes) > _MAX_SECURITY_SCHEMES:
        raise ValueError("securitySchemes exceeds the configured limit")
    result: list[OpenAPISecurityScheme] = []
    for name, raw_scheme in schemes.items():
        if not name or len(name) > 256:
            raise ValueError("security scheme name is invalid")
        scheme = _mapping(raw_scheme, f"security scheme {name}")
        scheme_type = _text(scheme.get("type"), f"security scheme {name} type", required=True, maximum=32)
        if scheme_type not in _SECURITY_TYPES:
            raise ValueError(f"security scheme {name} has an unsupported type")
        location = _text(scheme.get("in"), f"security scheme {name} location", maximum=16)
        parameter_name = _text(scheme.get("name"), f"security scheme {name} parameter name", maximum=256)
        if scheme_type == "apiKey" and (location not in {"query", "header", "cookie"} or not parameter_name):
            raise ValueError(f"apiKey security scheme {name} requires a name and header/query/cookie location")
        flows_value = scheme.get("flows")
        flows: tuple[str, ...] = ()
        if flows_value is not None:
            flows_mapping = _mapping(flows_value, f"security scheme {name} flows")
            flows = tuple(key for key in ("implicit", "password", "clientCredentials", "authorizationCode") if key in flows_mapping)
        result.append(OpenAPISecurityScheme(
            name=name,
            type=scheme_type,
            scheme=_text(scheme.get("scheme"), f"security scheme {name} scheme", maximum=128),
            bearer_format=_text(scheme.get("bearerFormat"), f"security scheme {name} bearerFormat", maximum=128),
            parameter_name=parameter_name,
            location=location,
            open_id_connect_url=_text(scheme.get("openIdConnectUrl"), f"security scheme {name} openIdConnectUrl", maximum=2048),
            oauth_flows=flows,
        ))
    return tuple(result)


def _parse_parameter(raw: Any) -> OpenAPIParameter | None:
    if not isinstance(raw, dict):
        raise ValueError("operation parameter must be an object")
    # References are deliberately not resolved, including local JSON Pointers.
    if "$ref" in raw:
        return None
    name = _text(raw.get("name"), "parameter name", required=True, maximum=256)
    location = _text(raw.get("in"), "parameter location", required=True, maximum=16)
    if location not in _PARAMETER_LOCATIONS:
        raise ValueError("parameter location must be path, query, header, or cookie")
    required = raw.get("required", False)
    if not isinstance(required, bool):
        raise ValueError("parameter required flag must be boolean")
    schema_type: str | None = None
    schema = raw.get("schema")
    if schema is not None:
        schema_mapping = _mapping(schema, "parameter schema")
        raw_type = schema_mapping.get("type")
        if isinstance(raw_type, str):
            schema_type = raw_type[:64]
        elif isinstance(raw_type, list) and all(isinstance(item, str) for item in raw_type):
            schema_type = "|".join(raw_type)[:128]
    return OpenAPIParameter(name, location, required, schema_type)  # type: ignore[arg-type]


def _parse_operation_parameters(path_parameters: Any, operation_parameters: Any) -> tuple[OpenAPIParameter, ...]:
    merged: dict[tuple[str, str], OpenAPIParameter] = {}
    for raw_list in (path_parameters, operation_parameters):
        if raw_list is None:
            continue
        if not isinstance(raw_list, list) or len(raw_list) > _MAX_PARAMETERS_PER_OPERATION:
            raise ValueError("parameters must be a bounded list")
        for raw in raw_list:
            parameter = _parse_parameter(raw)
            if parameter is not None:
                key = (parameter.name, parameter.location)
                if key not in merged and len(merged) >= _MAX_PARAMETERS_PER_OPERATION:
                    raise ValueError("combined path and operation parameters exceed the configured limit")
                merged[key] = parameter
    return tuple(merged.values())


def _parse_request_content_types(operation: dict[str, Any]) -> tuple[str, ...]:
    body = operation.get("requestBody")
    if body is None:
        return ()
    if not isinstance(body, dict):
        raise ValueError("requestBody must be an object")
    if "$ref" in body:
        return ()
    content = body.get("content")
    if content is None:
        return ()
    content_mapping = _mapping(content, "requestBody content")
    if len(content_mapping) > _MAX_MEDIA_TYPES:
        raise ValueError("requestBody content exceeds the media type limit")
    result: list[str] = []
    for media_type in content_mapping:
        if not media_type or len(media_type) > 256 or any(ord(char) < 0x20 for char in media_type):
            raise ValueError("requestBody contains an invalid media type")
        result.append(media_type)
    return tuple(result)


def parse_openapi_document(
    source: str,
    document_url: str,
    *,
    format: str = "auto",
) -> OpenAPIResult:
    """Parse OpenAPI 3.0/3.1 JSON or YAML without network access.

    Remote and local $ref values are intentionally left unresolved. Server
    URLs and operation paths are descriptive candidates only. The caller
    must enforce explicit authorization and exact scope before any request.
    """
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if len(source) > _MAX_DOCUMENT_CHARS:
        raise ValueError(f"source exceeds the {_MAX_DOCUMENT_CHARS}-character parsing limit")
    normalized_document_url = _validate_document_url(document_url)
    parsed = _load_document(source, format)
    version = _text(parsed.get("openapi"), "openapi version", required=True, maximum=32)
    if not re.fullmatch(r"3\.(?:0|1)\.\d+(?:[-+][A-Za-z0-9.-]+)?", version or ""):
        raise ValueError("only OpenAPI 3.0.x and 3.1.x documents are supported")

    info = _mapping(parsed.get("info"), "info")
    title = _text(info.get("title"), "info.title", required=True, maximum=512)
    api_version = _text(info.get("version"), "info.version", required=True, maximum=128)
    servers = _parse_servers(parsed.get("servers"), normalized_document_url, default=("/",))

    components = parsed.get("components")
    if components is None:
        components_mapping: dict[str, Any] = {}
    else:
        components_mapping = _mapping(components, "components")
    security_schemes = _parse_security_schemes(components_mapping.get("securitySchemes"))
    global_security = _parse_security_requirements(parsed.get("security"))
    known_scheme_names = {item.name for item in security_schemes}
    for requirement in global_security:
        for scheme_requirement in requirement.schemes:
            if scheme_requirement.scheme_name not in known_scheme_names:
                raise ValueError(f"security requirement references undefined scheme: {scheme_requirement.scheme_name}")

    paths = _mapping(parsed.get("paths"), "paths")
    if len(paths) > _MAX_PATHS:
        raise ValueError(f"paths exceeds the {_MAX_PATHS}-path limit")

    operations: list[OpenAPIOperationCandidate] = []
    for path, raw_item in paths.items():
        if not path or len(path) > 2048 or not path.startswith("/") or path.startswith("//"):
            raise ValueError("OpenAPI path keys must be bounded absolute-path templates")
        if any(ord(char) < 0x20 or char.isspace() for char in path) or "\\" in path or "?" in path or "#" in path:
            raise ValueError("OpenAPI path contains invalid characters")
        if any(segment in {".", ".."} for segment in path.split("/")):
            raise ValueError("OpenAPI path traversal segments are not permitted")
        path_item = _mapping(raw_item, f"path item {path}")
        path_parameters = path_item.get("parameters")
        path_servers = _parse_servers(path_item.get("servers"), normalized_document_url, default=servers)
        for method_key, raw_operation in path_item.items():
            method = method_key.lower()
            if method not in _HTTP_METHODS:
                continue
            operation = _mapping(raw_operation, f"{method.upper()} operation at {path}")
            if len(operations) >= _MAX_OPERATIONS:
                raise ValueError(f"operations exceeds the {_MAX_OPERATIONS}-operation limit")
            operation_servers = _parse_servers(operation.get("servers"), normalized_document_url, default=path_servers)
            operation_security = (
                _parse_security_requirements(operation["security"])
                if "security" in operation else global_security
            )
            for requirement in operation_security:
                for scheme_requirement in requirement.schemes:
                    if scheme_requirement.scheme_name not in known_scheme_names:
                        raise ValueError(f"security requirement references undefined scheme: {scheme_requirement.scheme_name}")
            operations.append(OpenAPIOperationCandidate(
                path=path,
                method=method.upper(),
                operation_id=_text(operation.get("operationId"), "operationId", maximum=512),
                parameters=_parse_operation_parameters(path_parameters, operation.get("parameters")),
                request_content_types=_parse_request_content_types(operation),
                servers=operation_servers,
                security_requirements=operation_security,
            ))

    return OpenAPIResult(
        document_url=normalized_document_url,
        openapi_version=version,
        title=title,  # type: ignore[arg-type]
        api_version=api_version,  # type: ignore[arg-type]
        servers=servers,
        security_schemes=security_schemes,
        security_requirements=global_security,
        operations=tuple(operations),
    )
