"""Persistence for normalized passive Discovery inventories.

The repository never commits or opens transactions. The SWARM Core caller owns
the SQLAlchemy session and transaction boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from swarm.engines.discovery.inventory import DiscoveryInventory, InventoryEndpoint
from swarm.storage.models import (
    DiscoveredEndpoint, DiscoveredParameter, DiscoveryEndpointMetadata,
    DiscoveryEndpointSource, DiscoverySecurityAlternative, DiscoverySecurityScheme,
    DiscoverySecurityScope, Target, utc_now,
)

_HTTP_TOKEN = re.compile(r"^[!#$%&'*+.^_\x60|~0-9A-Za-z-]+$")
_PARAMETER_LOCATIONS = {"path", "query", "header", "cookie", "body"}
_SOURCE_NAMES = {"link", "form", "javascript", "sitemap", "openapi", "har"}
_METADATA_TYPES = {
    "request_content_type", "server", "operation_id",
    "request_header_name", "cookie_name", "response_status",
}


@dataclass(frozen=True, slots=True)
class DiscoveryPersistenceResult:
    """Counts returned after staging an inventory in the caller's transaction."""

    endpoint_count: int
    created_endpoints: int
    updated_endpoints: int
    skipped_candidates: int


def _safe_text(value: object, *, field: str, max_length: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"Invalid {field}.")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"Invalid control character in {field}.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid Unicode in {field}.") from exc
    return value


def _sanitize_server(value: object) -> str:
    server = _safe_text(value, field="server metadata", max_length=8192)
    if any(char.isspace() for char in server) or "\\" in server:
        raise ValueError("Invalid server metadata.")
    try:
        parts = urlsplit(server)
        if parts.username is not None or parts.password is not None:
            raise ValueError("Server metadata must not contain user information.")
        if parts.scheme and parts.scheme.lower() not in {"http", "https"}:
            raise ValueError("Unsupported server metadata scheme.")
        if parts.scheme and not parts.hostname:
            raise ValueError("Absolute server metadata must include a hostname.")
        if not parts.scheme and parts.netloc:
            raise ValueError("Protocol-relative server metadata is not accepted.")
        if parts.netloc:
            if not parts.hostname or parts.netloc.endswith(":"):
                raise ValueError("Invalid server authority.")
            # OpenAPI permits variables in server authorities, including a
            # templated port such as {port}; validate literal ports only.
            if "{" not in parts.netloc and "}" not in parts.netloc:
                port = parts.port
                if port == 0:
                    raise ValueError("Invalid server port.")
        query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=512)
        for name, _query_value in query:
            _safe_text(name, field="server query parameter name", max_length=256)
        safe_query = urlencode([(name, "") for name, _ in query])
        return urlunsplit((parts.scheme, parts.netloc, parts.path, safe_query, ""))
    except ValueError as exc:
        raise ValueError("Invalid server metadata.") from exc


def _endpoint_identity(endpoint: InventoryEndpoint) -> str:
    if endpoint.url_kind == "absolute":
        value = _safe_text(endpoint.url, field="absolute endpoint URL", max_length=8192)
        if any(char.isspace() for char in value) or "\\" in value:
            raise ValueError("Invalid absolute endpoint URL.")
        try:
            parts = urlsplit(value)
            scheme = parts.scheme.lower()
            hostname = parts.hostname
            if (
                scheme not in {"http", "https"}
                or not hostname
                or parts.username is not None
                or parts.password is not None
                or parts.fragment
                or parts.netloc.endswith(":")
                or "%" in hostname
                or hostname.endswith(".")
            ):
                raise ValueError("Invalid absolute endpoint URL.")

            port = parts.port
            if port == 0:
                raise ValueError("Invalid absolute endpoint port.")
            try:
                address = ipaddress.ip_address(hostname)
                canonical_host = address.compressed
                netloc = f"[{canonical_host}]" if address.version == 6 else canonical_host
            except ValueError:
                canonical_host = hostname.encode("idna").decode("ascii").lower()
                label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
                if any(not label_pattern.fullmatch(label) for label in canonical_host.split(".")):
                    raise ValueError("Invalid absolute endpoint hostname.")
                netloc = canonical_host

            default_port = 443 if scheme == "https" else 80
            if port is not None and port != default_port:
                netloc = f"{netloc}:{port}"

            query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=512)
            for name, query_value in query:
                _safe_text(name, field="endpoint query parameter name", max_length=256)
                if query_value:
                    raise ValueError("Endpoint URL query values must be redacted before persistence.")
            return urlunsplit((scheme, netloc, parts.path or "/", "", ""))
        except (UnicodeError, ValueError) as exc:
            raise ValueError("Invalid absolute endpoint URL.") from exc

    if endpoint.url_kind == "path_template":
        value = _safe_text(endpoint.url, field="path template", max_length=8192)
        if (
            not value.startswith("/") or value.startswith("//")
            or "?" in value or "#" in value or "\\" in value
            or any(char.isspace() for char in value)
        ):
            raise ValueError("Invalid OpenAPI path template.")
        return value

    raise ValueError("Unsupported endpoint URL kind.")

def _validate_inventory(inventory: DiscoveryInventory):
    if not isinstance(inventory, DiscoveryInventory):
        raise TypeError("inventory must be a DiscoveryInventory.")
    if (
        len(inventory.endpoints) > 20_000
        or isinstance(inventory.skipped_candidates, bool)
        or not isinstance(inventory.skipped_candidates, int)
        or inventory.skipped_candidates < 0
    ):
        raise ValueError("Invalid inventory bounds.")

    prepared = []
    endpoint_identities = set()
    aggregate_parameters = 0
    aggregate_metadata = 0
    aggregate_security_schemes = 0
    aggregate_security_scopes = 0
    for endpoint in inventory.endpoints:
        if not isinstance(endpoint.method, str) or not _HTTP_TOKEN.fullmatch(endpoint.method):
            raise ValueError("Invalid endpoint HTTP method.")
        if endpoint.method != endpoint.method.upper():
            raise ValueError("Endpoint HTTP methods must be uppercase.")
        identity_url = _endpoint_identity(endpoint)
        endpoint_identity = (endpoint.method, endpoint.url_kind, identity_url)
        if endpoint_identity in endpoint_identities:
            raise ValueError("Inventory contains duplicate endpoint identities.")
        endpoint_identities.add(endpoint_identity)
        if (
            not endpoint.sources
            or any(not isinstance(source, str) or source not in _SOURCE_NAMES for source in endpoint.sources)
            or len(set(endpoint.sources)) != len(endpoint.sources)
        ):
            raise ValueError("Invalid endpoint source provenance.")

        if len(endpoint.parameters) > 512:
            raise ValueError("Too many parameters on endpoint.")
        aggregate_parameters += len(endpoint.parameters)
        if aggregate_parameters > 250_000:
            raise ValueError("Inventory exceeds the aggregate parameter persistence limit.")
        parameter_identities = set()
        for parameter in endpoint.parameters:
            _safe_text(parameter.name, field="parameter name", max_length=256)
            if not isinstance(parameter.location, str) or parameter.location not in _PARAMETER_LOCATIONS:
                raise ValueError("Invalid parameter location.")
            parameter_identity = (parameter.location, parameter.name)
            if parameter_identity in parameter_identities:
                raise ValueError("Duplicate parameter identity in endpoint inventory.")
            parameter_identities.add(parameter_identity)
            if parameter.input_type is not None:
                _safe_text(parameter.input_type, field="parameter input type", max_length=64)
            if parameter.schema_type is not None:
                _safe_text(parameter.schema_type, field="parameter schema type", max_length=64)
            if not isinstance(parameter.required, bool):
                raise ValueError("Invalid parameter required flag.")

        metadata = {kind: [] for kind in _METADATA_TYPES}
        for value in endpoint.request_content_types:
            metadata["request_content_type"].append(
                _safe_text(value, field="request content type", max_length=256)
            )
        for value in endpoint.servers:
            metadata["server"].append(_sanitize_server(value))
        for value in endpoint.operation_ids:
            metadata["operation_id"].append(
                _safe_text(value, field="operation ID", max_length=256)
            )
        for value in endpoint.request_header_names:
            metadata["request_header_name"].append(
                _safe_text(value, field="request header name", max_length=256)
            )
        for value in endpoint.cookie_names:
            metadata["cookie_name"].append(
                _safe_text(value, field="cookie name", max_length=256)
            )
        for value in endpoint.response_statuses:
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 999:
                raise ValueError("Invalid HTTP response status metadata.")
            metadata["response_status"].append(str(value))

        aggregate_metadata += sum(len(values) for values in metadata.values())
        if aggregate_metadata > 200_000:
            raise ValueError("Inventory exceeds the aggregate metadata persistence limit.")
        if len(endpoint.security_alternatives) > 100:
            raise ValueError("Too many OpenAPI security alternatives.")
        for alternative in endpoint.security_alternatives:
            if len(alternative) > 100:
                raise ValueError("Too many schemes in a security alternative.")
            aggregate_security_schemes += len(alternative)
            scheme_names = set()
            for scheme_name, scopes in alternative:
                _safe_text(scheme_name, field="security scheme name", max_length=128)
                if scheme_name in scheme_names:
                    raise ValueError("Duplicate security scheme in one alternative.")
                scheme_names.add(scheme_name)
                if len(scopes) > 100:
                    raise ValueError("Too many security scopes.")
                aggregate_security_scopes += len(scopes)
                for scope in scopes:
                    _safe_text(scope, field="security scope", max_length=256)
        if aggregate_security_schemes > 50_000 or aggregate_security_scopes > 100_000:
            raise ValueError("Inventory exceeds aggregate security metadata limits.")

        prepared.append((endpoint, identity_url, metadata))
    return prepared


def _canonical_security_alternatives(endpoint: InventoryEndpoint):
    groups = set()
    for alternative in endpoint.security_alternatives:
        normalized_schemes = tuple(sorted(
            (scheme_name, tuple(sorted(set(scopes))))
            for scheme_name, scopes in alternative
        ))
        groups.add(normalized_schemes)
    return sorted(groups)


def persist_discovery_inventory(
    session: Session,
    *,
    target_id: str,
    inventory: DiscoveryInventory,
) -> DiscoveryPersistenceResult:
    """Stage an inventory import in the caller's transaction.

    The caller must use a transaction, normally via a sessions.begin() context.
    Repeated imports merge metadata into existing endpoint identities. No
    authorization is granted by persisting imported endpoint candidates.
    """
    _safe_text(target_id, field="target ID", max_length=36)
    prepared = _validate_inventory(inventory)
    if session.get(Target, target_id) is None:
        raise ValueError("Target does not exist.")

    now = utc_now()
    created = 0
    updated = 0

    for endpoint_data, identity_url, metadata in prepared:
        endpoint = session.scalar(select(DiscoveredEndpoint).where(
            DiscoveredEndpoint.target_id == target_id,
            DiscoveredEndpoint.method == endpoint_data.method,
            DiscoveredEndpoint.url_kind == endpoint_data.url_kind,
            DiscoveredEndpoint.identity_url == identity_url,
        ))
        is_new_endpoint = endpoint is None
        if is_new_endpoint:
            endpoint = DiscoveredEndpoint(
                target_id=target_id,
                method=endpoint_data.method,
                url=endpoint_data.url,
                url_kind=endpoint_data.url_kind,
                identity_url=identity_url,
                first_seen_at=now,
                last_seen_at=now,
                id=str(uuid4()),
            )
            session.add(endpoint)
            created += 1
        else:
            endpoint.last_seen_at = now
            updated += 1

        for source in endpoint_data.sources:
            source_row = None if is_new_endpoint else session.scalar(select(DiscoveryEndpointSource).where(
                DiscoveryEndpointSource.endpoint_id == endpoint.id,
                DiscoveryEndpointSource.source == source,
            ))
            if source_row is None:
                session.add(DiscoveryEndpointSource(
                    endpoint_id=endpoint.id, source=source,
                    first_seen_at=now, last_seen_at=now,
                ))
            else:
                source_row.last_seen_at = now

        for parameter in endpoint_data.parameters:
            parameter_row = None if is_new_endpoint else session.scalar(select(DiscoveredParameter).where(
                DiscoveredParameter.endpoint_id == endpoint.id,
                DiscoveredParameter.location == parameter.location,
                DiscoveredParameter.name == parameter.name,
            ))
            if parameter_row is None:
                session.add(DiscoveredParameter(
                    endpoint_id=endpoint.id,
                    location=parameter.location,
                    name=parameter.name,
                    input_type=parameter.input_type,
                    required=parameter.required,
                    schema_type=parameter.schema_type,
                    first_seen_at=now,
                    last_seen_at=now,
                ))
            else:
                parameter_row.input_type = parameter_row.input_type or parameter.input_type
                parameter_row.required = parameter_row.required or parameter.required
                parameter_row.schema_type = parameter_row.schema_type or parameter.schema_type
                parameter_row.last_seen_at = now

        for metadata_type, values in metadata.items():
            for value in set(values):
                exists = None if is_new_endpoint else session.scalar(select(DiscoveryEndpointMetadata.id).where(
                    DiscoveryEndpointMetadata.endpoint_id == endpoint.id,
                    DiscoveryEndpointMetadata.metadata_type == metadata_type,
                    DiscoveryEndpointMetadata.value == value,
                ))
                if exists is None:
                    session.add(DiscoveryEndpointMetadata(
                        endpoint_id=endpoint.id,
                        metadata_type=metadata_type,
                        value=value,
                    ))

        existing_alternatives = [] if is_new_endpoint else session.scalars(
            select(DiscoverySecurityAlternative)
            .where(DiscoverySecurityAlternative.endpoint_id == endpoint.id)
            .options(
                selectinload(DiscoverySecurityAlternative.schemes)
                .selectinload(DiscoverySecurityScheme.scopes)
            )
        ).all()
        existing_groups = set()
        next_index = 0
        for alternative in existing_alternatives:
            next_index = max(next_index, alternative.alternative_index + 1)
            group = tuple(sorted(
                (
                    scheme.scheme_name,
                    tuple(sorted(scope.scope for scope in scheme.scopes)),
                )
                for scheme in alternative.schemes
            ))
            existing_groups.add(group)

        for group in _canonical_security_alternatives(endpoint_data):
            if group in existing_groups:
                continue
            alternative_row = DiscoverySecurityAlternative(
                endpoint=endpoint, alternative_index=next_index
            )
            session.add(alternative_row)
            next_index += 1
            for scheme_name, scopes in group:
                scheme_row = DiscoverySecurityScheme(
                    alternative=alternative_row, scheme_name=scheme_name
                )
                session.add(scheme_row)
                for scope in scopes:
                    session.add(DiscoverySecurityScope(
                        scheme=scheme_row, scope=scope
                    ))

    # One flush stages the complete import. The caller still owns commit/rollback.
    session.flush()

    return DiscoveryPersistenceResult(
        endpoint_count=len(prepared),
        created_endpoints=created,
        updated_endpoints=updated,
        skipped_candidates=inventory.skipped_candidates,
    )
