from sqlalchemy import inspect, select, text

import pytest

from swarm.config import Settings
from swarm.storage.database import Database, upgrade_database
from swarm.storage.models import (
    AuthorizationGrant,
    Base,
    HttpObservation,
    Project,
    Target,
)


def test_upgrade_creates_schema_and_is_idempotent(tmp_path) -> None:
    database = Database(Settings(database_path=tmp_path / "fresh.db"))
    try:
        upgrade_database(database.engine)
        upgrade_database(database.engine)
        tables = set(inspect(database.engine).get_table_names())
        assert {
            "projects",
            "targets",
            "authorization_grants",
            "http_observations",
            "discovered_endpoints",
            "discovery_endpoint_sources",
            "discovered_parameters",
            "discovery_endpoint_metadata",
            "discovery_security_alternatives",
            "discovery_security_schemes",
            "discovery_security_scopes",
            "security_findings",
            "alembic_version",
        } <= tables
        with database.engine.connect() as connection:
            assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_refresh_finding_status_check"
            assert "status" in {column["name"] for column in inspect(connection).get_columns("security_findings")}
            status_check = next(
                constraint for constraint in inspect(connection).get_check_constraints("security_findings")
                if constraint["name"] == "ck_security_finding_status"
            )
            assert "awaiting_verification" in status_check["sqltext"]
            assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    finally:
        database.close()


def test_upgrade_adopts_existing_schema_without_losing_data(tmp_path) -> None:
    database = Database(Settings(database_path=tmp_path / "legacy.db"))
    try:
        Base.metadata.create_all(
            database.engine,
            tables=[
                Project.__table__,
                Target.__table__,
                AuthorizationGrant.__table__,
                HttpObservation.__table__,
            ],
        )
        with database.sessions.begin() as session:
            session.add(Project(name="Existing lab history"))
        upgrade_database(database.engine)
        with database.sessions() as session:
            projects = session.scalars(select(Project)).all()
            assert [project.name for project in projects] == ["Existing lab history"]
        with database.engine.connect() as connection:
            assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_refresh_finding_status_check"
    finally:
        database.close()


def test_upgrade_refuses_partial_existing_schema(tmp_path) -> None:
    database = Database(Settings(database_path=tmp_path / "partial.db"))
    try:
        with database.engine.begin() as connection:
            connection.exec_driver_sql("CREATE TABLE projects (id TEXT PRIMARY KEY)")
        with pytest.raises(RuntimeError, match="partial or unexpected schema"):
            upgrade_database(database.engine)
    finally:
        database.close()
