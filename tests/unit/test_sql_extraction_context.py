from __future__ import annotations

import pytest

from swarm.engines.sql.extraction_context import ExtractionSession, endpoint_identity


def _session(**overrides):
    values = {
        "target_id": "target-1",
        "finding_id": "finding-1",
        "target_url": "https://example.test",
        "endpoint": "https://example.test/item?id=7",
        "parameter": "id",
        "dbms": "mysql",
        "union_columns": 3,
        "union_quote_style": "single",
        "boolean_true_suffix": " AND 1=1",
        "boolean_false_suffix": " AND 1=2",
        "error_dbms": "mysql",
    }
    values.update(overrides)
    return ExtractionSession(**values)


def test_extraction_session_round_trip_preserves_verified_channels():
    session = _session()
    restored = ExtractionSession.from_dict(session.to_dict())
    assert restored == session
    assert restored.union_columns == 3
    assert restored.boolean_true_suffix == " AND 1=1"
    assert restored.error_dbms == "mysql"


def test_extraction_session_is_bound_to_target_finding_endpoint_and_parameter():
    session = _session()
    assert session.matches(
        target_id="target-1", finding_id="finding-1",
        target_url="https://example.test/", endpoint="https://example.test/item?id=99",
        parameter="id",
    )
    assert not session.matches(
        target_id="target-2", finding_id="finding-1",
        target_url="https://example.test", endpoint="https://example.test/item?id=7",
        parameter="id",
    )
    assert not session.matches(
        target_id="target-1", finding_id="finding-2",
        target_url="https://example.test", endpoint="https://example.test/item?id=7",
        parameter="id",
    )
    assert not session.matches(
        target_id="target-1", finding_id="finding-1",
        target_url="https://example.test", endpoint="https://example.test/other?id=7",
        parameter="id",
    )
    assert not session.matches(
        target_id="target-1", finding_id="finding-1",
        target_url="https://example.test", endpoint="https://example.test/item?id=7",
        parameter="other",
    )


def test_endpoint_identity_ignores_query_values_but_preserves_path_and_origin():
    assert endpoint_identity("HTTPS://Example.test/item?id=1#frag") == "https://example.test/item"
    assert endpoint_identity("https://example.test:8443/item") != endpoint_identity("https://example.test/item")
    assert endpoint_identity("https://example.test/other") != endpoint_identity("https://example.test/item")


@pytest.mark.parametrize("overrides", [
    {"union_columns": True},
    {"union_columns": 21},
    {"union_columns": 2, "union_quote_style": "backtick"},
    {"boolean_true_suffix": " AND 1=1\n"},
    {"boolean_true_suffix": " AND 1=1", "boolean_false_suffix": None},
    {"dbms": "sqlite"},
    {"dbms": "postgresql", "error_dbms": "mysql"},
])
def test_extraction_session_rejects_unverified_or_unsafe_profile_fields(overrides):
    with pytest.raises(ValueError):
        _session(**overrides)


def test_deserialization_rejects_tampered_endpoint_identity_and_unknown_schema():
    data = _session().to_dict()
    data["endpoint_identity"] = "https://attacker.test/item"
    with pytest.raises(ValueError):
        ExtractionSession.from_dict(data)
    data = _session().to_dict()
    data["schema_version"] = 99
    with pytest.raises(ValueError):
        ExtractionSession.from_dict(data)


def test_profile_does_not_contain_credentials_or_raw_parameter_values():
    data = _session().to_dict()
    assert not any(key in data for key in ("cookie", "authorization", "headers", "raw_parameter_value"))
    assert "id=7" not in repr(data)
