"""Regression tests for SQLi channel status and safe body discovery."""
import pytest

from swarm.engines.sql.metadata_channels import (
    ChannelAssessment, ChannelState, channel_assessment, channel_report,
    discover_body_fields, select_available_channel,
)


def test_injection_confirmation_does_not_make_channel_available():
    assert channel_assessment("boolean", tested=True).state is ChannelState.VERIFICATION_FAILED


def test_http_success_without_independent_metadata_is_inconclusive():
    item = channel_assessment("error", tested=True, verification_passed=True)
    assert item.state is ChannelState.EXTRACTION_INCONCLUSIVE


def test_reflected_marker_is_never_accepted_as_channel_evidence():
    item = channel_assessment("union", tested=True, verification_passed=True,
                              independent_result=True, reflected_only=True,
                              valid_result_count=1)
    assert item.state is ChannelState.EXTRACTION_INCONCLUSIVE


def test_available_requires_independent_non_reflected_validated_result():
    item = channel_assessment("error", tested=True, verification_passed=True,
                              independent_result=True, valid_result_count=2)
    assert item.state is ChannelState.AVAILABLE


def test_available_state_cannot_be_fabricated_by_direct_construction():
    with pytest.raises(ValueError, match="independent"):
        ChannelAssessment("union", ChannelState.AVAILABLE)


def test_time_based_detection_is_never_selected_as_metadata_channel():
    time = channel_assessment("time", tested=True, verification_passed=True,
                              independent_result=True, valid_result_count=1)
    assert select_available_channel([time]) is None


def test_channel_selection_is_deterministic():
    boolean = channel_assessment("boolean", tested=True, verification_passed=True,
                                 independent_result=True, valid_result_count=1)
    union = channel_assessment("union", tested=True, verification_passed=True,
                               independent_result=True, valid_result_count=1)
    assert select_available_channel([union, boolean]) is boolean


def test_report_contains_all_channels_without_raw_values():
    report = channel_report([channel_assessment("union")])
    assert [item["channel"] for item in report] == ["error", "boolean", "union", "time"]
    assert all("payload" not in item and "value" not in item for item in report)


def test_json_discovery_returns_field_paths_and_excludes_sensitive_names():
    body = b'{"user":{"name":"alice","password":"secret"},"query":"books","items":[{"id":3}]}'
    fields = discover_body_fields("application/json", body)
    assert "user" in fields and "user.name" in fields and "query" in fields
    assert "user.password" not in fields
    assert "items.id" in fields
    assert "alice" not in fields and "secret" not in fields


def test_xml_discovery_returns_field_paths_without_values():
    body = b'<request><filter>books</filter><session_token>secret</session_token><sort><by>name</by></sort></request>'
    fields = discover_body_fields("application/xml", body)
    assert "request.filter" in fields
    assert "request.sort.by" in fields
    assert not any("session_token" in item for item in fields)
    assert "books" not in fields and "secret" not in fields


def test_json_xml_discovery_rejects_doctype_and_entity_declarations():
    xml = b'<!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>'
    assert discover_body_fields("application/xml", xml) == ()


def test_body_discovery_is_bounded_and_ignores_other_media_types():
    assert discover_body_fields("text/plain", b'{"name":"a"}') == ()
    assert discover_body_fields("application/json", b"x" * (256 * 1024 + 1)) == ()
    assert discover_body_fields("application/json", b'{"bad":') == ()


def test_unsupported_adapter_is_distinct_from_not_tested_channel():
    unsupported = channel_assessment("error", supported=False)
    untouched = channel_assessment("boolean")
    assert unsupported.state is ChannelState.UNSUPPORTED
    assert untouched.state is ChannelState.NOT_TESTED
