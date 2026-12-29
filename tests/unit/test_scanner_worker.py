"""Tests for the isolated SQLi assessment worker."""

from swarm.engines.discovery import ParameterCandidate
from swarm.gui.scanner_worker import _safe_post_form_context


def test_safe_post_assessment_rebuilds_form_with_synthetic_value_and_csrf_only():
    parameters = (
        ParameterCandidate("csrf_token", "body", "hidden", "csrf-ephemeral"),
        ParameterCandidate("username", "body", "text"),
        ParameterCandidate("answer", "body", "radio", "1", True),
        ParameterCandidate("client_side_control_challenge_php_submit_button", "body", "submit", "Submit", True),
        ParameterCandidate("submit", "body", "submit", "Search", True),
    )

    pairs, original = _safe_post_form_context(parameters, "username")

    assert original == "swarmprobe"
    assert pairs == (
        ("csrf_token", "csrf-ephemeral"),
        ("username", "swarmprobe"),
        ("submit", "Search"),
    )
    assert "answer" not in dict(pairs)
    assert "client_side_control_challenge_php_submit_button" not in dict(pairs)


def test_safe_post_assessment_uses_numeric_synthetic_value_for_id():
    parameters = (
        ParameterCandidate("id", "body", "number"),
        ParameterCandidate("submit", "body", "submit", "Search", True),
    )

    pairs, original = _safe_post_form_context(parameters, "id")

    assert original == "1"
    assert pairs == (("id", "1"), ("submit", "Search"))


def test_safe_post_assessment_refuses_unknown_or_sensitive_fields():
    parameters = (
        ParameterCandidate("password", "body", "password"),
        ParameterCandidate("session_token", "body", "hidden", "secret"),
        ParameterCandidate("file", "body", "file"),
    )

    pairs, original = _safe_post_form_context(parameters, "password")

    assert pairs == ()
    assert original == ""
