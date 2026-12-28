from sqlalchemy import func, select
import pytest

from swarm.config import Settings
from swarm.engines.discovery.inventory import (
    DiscoveryInventory,
    InventoryEndpoint,
    InventoryParameter,
)
from swarm.storage.database import Database
from swarm.storage.models import (
    DiscoveredEndpoint,
    DiscoveredParameter,
    DiscoveryEndpointMetadata,
    DiscoveryEndpointSource,
    DiscoverySecurityAlternative,
    DiscoverySecurityScheme,
    DiscoverySecurityScope,
    Project,
    Target,
)
from swarm.storage.repositories import persist_discovery_inventory


def _setup_target(tmp_path):
    database = Database(Settings(database_path=tmp_path / "discovery.db"))
    database.upgrade_schema()
    with database.sessions.begin() as session:
        project = Project(name="Persistence test")
        target = Target(project=project, base_url="https://app.example.test")
        session.add(project)
        session.flush()
        target_id = target.id
    return database, target_id


def _inventory(
    *,
    url="https://app.example.test/search?q=",
    source="link",
    parameters=(InventoryParameter("q", "query"),),
):
    endpoint = InventoryEndpoint(
        method="GET",
        url=url,
        url_kind="absolute",
        sources=(source,),
        parameters=parameters,
        request_content_types=("application/json",),
        servers=("https://api.example.test/v1?token=must-not-persist",),
        operation_ids=("search",),
        request_header_names=("Authorization", "Content-Type"),
        cookie_names=("session",),
        response_statuses=(200,),
        security_alternatives=(
            (("apiKey", ()),),
            (("oauth", ("read", "write")),),
            (),
        ),
    )
    return DiscoveryInventory((endpoint,), skipped_candidates=0)


def test_persists_inventory_and_preserves_metadata_without_values(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        with database.sessions.begin() as session:
            result = persist_discovery_inventory(
                session, target_id=target_id, inventory=_inventory()
            )
            assert result.endpoint_count == 1
            assert result.created_endpoints == 1
            assert result.updated_endpoints == 0

        with database.sessions() as session:
            endpoint = session.scalar(select(DiscoveredEndpoint))
            assert endpoint is not None
            assert endpoint.target_id == target_id
            assert endpoint.url == "https://app.example.test/search?q="
            assert endpoint.identity_url == "https://app.example.test/search"
            assert {(item.name, item.location) for item in endpoint.parameters} == {
                ("q", "query")
            }
            metadata = {
                (item.metadata_type, item.value)
                for item in session.scalars(select(DiscoveryEndpointMetadata))
            }
            assert ("server", "https://api.example.test/v1?token=") in metadata
            assert ("response_status", "200") in metadata
            assert ("request_header_name", "Authorization") in metadata
            assert all("must-not-persist" not in value for _kind, value in metadata)
            assert session.scalar(select(func.count()).select_from(DiscoverySecurityAlternative)) == 3
            assert session.scalar(select(func.count()).select_from(DiscoverySecurityScheme)) == 2
            assert session.scalar(select(func.count()).select_from(DiscoverySecurityScope)) == 2
    finally:
        database.close()


def test_reimport_is_idempotent_and_merges_query_parameters_and_sources(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        first = _inventory()
        second = _inventory(
            url="https://app.example.test/search?page=",
            source="har",
            parameters=(InventoryParameter("page", "query"),),
        )
        with database.sessions.begin() as session:
            first_result = persist_discovery_inventory(
                session, target_id=target_id, inventory=first
            )
            second_result = persist_discovery_inventory(
                session, target_id=target_id, inventory=second
            )
            assert first_result.created_endpoints == 1
            assert second_result.created_endpoints == 0
            assert second_result.updated_endpoints == 1

        with database.sessions() as session:
            assert session.scalar(select(func.count()).select_from(DiscoveredEndpoint)) == 1
            endpoint = session.scalar(select(DiscoveredEndpoint))
            assert endpoint is not None
            assert {(item.name, item.location) for item in endpoint.parameters} == {
                ("q", "query"),
                ("page", "query"),
            }
            assert {item.source for item in endpoint.sources} == {"link", "har"}
            assert session.scalar(select(func.count()).select_from(DiscoverySecurityAlternative)) == 3
    finally:
        database.close()


def test_endpoint_identity_is_scoped_to_target(tmp_path) -> None:
    database, first_target_id = _setup_target(tmp_path)
    try:
        with database.sessions.begin() as session:
            project = Project(name="Second project")
            second_target = Target(project=project, base_url="https://app.example.test")
            session.add(project)
            session.flush()
            second_target_id = second_target.id

        with database.sessions.begin() as session:
            persist_discovery_inventory(
                session, target_id=first_target_id, inventory=_inventory()
            )
            persist_discovery_inventory(
                session, target_id=second_target_id, inventory=_inventory()
            )

        with database.sessions() as session:
            assert session.scalar(select(func.count()).select_from(DiscoveredEndpoint)) == 2
    finally:
        database.close()


def test_invalid_inventory_is_rejected_before_any_endpoint_is_staged(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        valid = _inventory().endpoints[0]
        invalid = InventoryEndpoint(
            method="GET",
            url="https://app.example.test/private?token=secret",
            url_kind="absolute",
            sources=("link",),
            parameters=(),
            request_content_types=(),
            servers=(),
            operation_ids=(),
            request_header_names=(),
            cookie_names=(),
            response_statuses=(),
            security_alternatives=(),
        )
        inventory = DiscoveryInventory((valid, invalid), skipped_candidates=0)

        with database.sessions.begin() as session:
            with pytest.raises(ValueError, match="Invalid absolute endpoint URL"):
                persist_discovery_inventory(
                    session, target_id=target_id, inventory=inventory
                )

        with database.sessions() as session:
            assert session.scalar(select(func.count()).select_from(DiscoveredEndpoint)) == 0
    finally:
        database.close()


def test_persistence_rejects_unknown_target(tmp_path) -> None:
    database, _target_id = _setup_target(tmp_path)
    try:
        with database.sessions.begin() as session:
            with pytest.raises(ValueError, match="Target does not exist"):
                persist_discovery_inventory(
                    session,
                    target_id="00000000-0000-0000-0000-000000000000",
                    inventory=_inventory(),
                )
    finally:
        database.close()


def test_deleting_target_cascades_all_discovery_records(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        with database.sessions.begin() as session:
            persist_discovery_inventory(
                session, target_id=target_id, inventory=_inventory()
            )

        with database.sessions.begin() as session:
            target = session.get(Target, target_id)
            assert target is not None
            session.delete(target)

        with database.sessions() as session:
            for model in (
                DiscoveredEndpoint,
                DiscoveredParameter,
                DiscoveryEndpointSource,
                DiscoveryEndpointMetadata,
                DiscoverySecurityAlternative,
                DiscoverySecurityScheme,
                DiscoverySecurityScope,
            ):
                assert session.scalar(select(func.count()).select_from(model)) == 0
    finally:
        database.close()


def test_reimport_enriches_existing_parameter_schema_metadata(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        first = _inventory(parameters=(InventoryParameter("id", "query"),))
        second = _inventory(
            parameters=(
                InventoryParameter(
                    "id", "query", input_type="url", required=True, schema_type="integer"
                ),
            )
        )
        with database.sessions.begin() as session:
            persist_discovery_inventory(session, target_id=target_id, inventory=first)
            persist_discovery_inventory(session, target_id=target_id, inventory=second)

        with database.sessions() as session:
            parameter = session.scalar(select(DiscoveredParameter))
            assert parameter is not None
            assert parameter.input_type == "url"
            assert parameter.required is True
            assert parameter.schema_type == "integer"
    finally:
        database.close()


def test_server_userinfo_is_rejected_before_persistence(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        endpoint = InventoryEndpoint(
            method="GET",
            url="https://app.example.test/",
            url_kind="absolute",
            sources=("openapi",),
            parameters=(),
            request_content_types=(),
            servers=("https://user:password@api.example.test/",),
            operation_ids=(),
            request_header_names=(),
            cookie_names=(),
            response_statuses=(),
            security_alternatives=(),
        )
        with database.sessions.begin() as session:
            with pytest.raises(ValueError, match="Invalid server metadata"):
                persist_discovery_inventory(
                    session,
                    target_id=target_id,
                    inventory=DiscoveryInventory((endpoint,), skipped_candidates=0),
                )

        with database.sessions() as session:
            assert session.scalar(select(func.count()).select_from(DiscoveredEndpoint)) == 0
    finally:
        database.close()


def test_openapi_server_variable_templates_are_preserved_safely(tmp_path) -> None:
    database, target_id = _setup_target(tmp_path)
    try:
        endpoint = InventoryEndpoint(
            method="GET",
            url="/v1/items/{itemId}",
            url_kind="path_template",
            sources=("openapi",),
            parameters=(InventoryParameter("itemId", "path", required=True),),
            request_content_types=("application/json",),
            servers=("https://{region}.api.example.test:{port}/v1?token={token}",),
            operation_ids=("getItem",),
            request_header_names=(),
            cookie_names=(),
            response_statuses=(),
            security_alternatives=(),
        )
        with database.sessions.begin() as session:
            persist_discovery_inventory(
                session,
                target_id=target_id,
                inventory=DiscoveryInventory((endpoint,), skipped_candidates=0),
            )

        with database.sessions() as session:
            stored = session.scalar(select(DiscoveryEndpointMetadata).where(
                DiscoveryEndpointMetadata.metadata_type == "server"
            ))
            assert stored is not None
            assert stored.value == "https://{region}.api.example.test:{port}/v1?token="
    finally:
        database.close()
