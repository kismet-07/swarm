import pytest
from sqlalchemy import select

from swarm.config import Settings
from swarm.core.lab_probe import run_authorized_lab_probe
from swarm.storage.database import Database
from swarm.storage.models import AuthorizationGrant, HttpObservation, Project, Target


def test_lab_probe_requires_explicit_confirmation(tmp_path) -> None:
    settings = Settings(database_path=tmp_path / "swarm.db")
    database = Database(settings)
    database.create_schema_for_tests()
    try:
        with pytest.raises(PermissionError):
            run_authorized_lab_probe(
                database,
                settings,
                target_url="http://192.168.56.101:8080/",
                authorization_note="Authorized local lab machine",
                confirmed_authorization=False,
            )
    finally:
        database.close()


def test_lab_probe_persists_authorization_and_observation(monkeypatch, tmp_path) -> None:
    from swarm.core import lab_probe

    class FakeResult:
        requested_url = "http://192.168.56.101:8080/"
        method = "GET"
        status_code = 200
        duration_ms = 3
        response_bytes = 5
        body_sha256 = "a" * 64

    class FakeClient:
        def __init__(self, _settings):
            pass

        def probe(self, _scope):
            return FakeResult()

    monkeypatch.setattr(lab_probe, "HttpAssessmentClient", FakeClient)
    settings = Settings(database_path=tmp_path / "swarm.db")
    database = Database(settings)
    database.create_schema_for_tests()
    try:
        run_authorized_lab_probe(
            database,
            settings,
            target_url="http://192.168.56.101:8080/",
            authorization_note="Owned local lab instance for testing",
            confirmed_authorization=True,
        )
        with database.sessions() as session:
            assert len(session.scalars(select(Project)).all()) == 1
            assert len(session.scalars(select(Target)).all()) == 1
            assert len(session.scalars(select(AuthorizationGrant)).all()) == 1
            observations = session.scalars(select(HttpObservation)).all()
            assert len(observations) == 1
            assert observations[0].status_code == 200
    finally:
        database.close()
