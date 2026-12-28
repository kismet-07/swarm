import json

import pytest
from sqlalchemy import select

from swarm import dvwa_sqli
from swarm.config import Settings
from swarm.core import dvwa_assessment
from swarm.core.dvwa_assessment import run_dvwa_sqli_assessment
from swarm.engines.sql.dvwa import (
    DvwaBooleanSqliDetector,
    DvwaSqliResult,
    DvwaTestObservation,
)
from swarm.security.local_lab import (
    LocalLabResponse,
    LocalLabScope,
    validate_dvwa_cookie,
)
from swarm.security.scope import ScopeViolation
from swarm.storage.database import Database
from swarm.storage.models import (
    AuthorizationGrant,
    HttpObservation,
    SecurityFinding,
)


GOOD_COOKIE = "PHPSESSID=Abcdef1234567890; security=low"


def test_cli_rejects_invalid_target_before_prompting_for_cookie(monkeypatch, capsys) -> None:
    def unexpected_prompt(*_args, **_kwargs):
        pytest.fail("CLI must validate the target before requesting the session cookie.")

    monkeypatch.setattr(dvwa_sqli.getpass, "getpass", unexpected_prompt)
    exit_code = dvwa_sqli.main(
        [
            "--target", "http://example.com/",
            "--authorization-note", "Authorized local test target",
            "--i-am-authorized",
        ]
    )
    assert exit_code == 2
    assert "Preflight validation failed" in capsys.readouterr().err


def test_cli_rejects_short_authorization_note_before_prompting_for_cookie(monkeypatch) -> None:
    def unexpected_prompt(*_args, **_kwargs):
        pytest.fail("CLI must validate authorization metadata before requesting the cookie.")

    monkeypatch.setattr(dvwa_sqli.getpass, "getpass", unexpected_prompt)
    exit_code = dvwa_sqli.main(
        [
            "--authorization-note", "short",
            "--i-am-authorized",
        ]
    )
    assert exit_code == 2


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/dvwa",
        "http://localhost/dvwa",
        "http://127.0.0.2/dvwa",
        "http://192.168.1.10/dvwa",
        "http://10.0.0.5/dvwa",
        "http://127.0.0.1:8080/dvwa",
        "http://127.0.0.1:/dvwa",
        "http://127.0.0.1/dvwa/vulnerabilities/sqli/",
        "http://127.0.0.1/dvwa?x=1",
        "http://user@127.0.0.1/dvwa",
    ],
)
def test_local_lab_scope_rejects_anything_outside_fixed_target(url: str) -> None:
    with pytest.raises(ScopeViolation):
        LocalLabScope.from_target_url(url)


def test_local_lab_scope_accepts_only_fixed_loopback_target() -> None:
    scope = LocalLabScope.from_target_url("http://127.0.0.1/dvwa/")
    assert scope.target_url == "http://127.0.0.1:80/dvwa"
    url = scope.request_url("1' AND '1'='1")
    assert url.startswith("http://127.0.0.1:80/dvwa/vulnerabilities/sqli/?")
    assert "Submit=Submit" in url


def test_local_lab_scope_cannot_be_constructed_with_overridden_fields() -> None:
    with pytest.raises(ScopeViolation):
        LocalLabScope(
            target_url="http://127.0.0.1:80/dvwa",
            endpoint_path="/admin/",
        )


def test_local_lab_scope_rejects_arbitrary_injection_values() -> None:
    scope = LocalLabScope.from_target_url("http://127.0.0.1/dvwa")
    with pytest.raises(ValueError, match="three fixed"):
        scope.request_url("1 UNION SELECT user, password FROM users")


@pytest.mark.parametrize(
    "cookie",
    [
        "",
        "PHPSESSID=short; security=low",
        "PHPSESSID=Abcdef1234567890; security=high",
        "PHPSESSID=Abcdef1234567890",
        "PHPSESSID=Abcdef1234567890; security=low; other=value",
        "PHPSESSID=Abcdef1234567890; PHPSESSID=Other1234567890; security=low",
        "PHPSESSID=Abcdef1234567890\r\nX-Evil: yes; security=low",
    ],
)
def test_dvwa_cookie_validation_rejects_invalid_or_extra_cookies(cookie: str) -> None:
    with pytest.raises(ValueError):
        validate_dvwa_cookie(cookie)


def test_dvwa_cookie_validation_returns_only_expected_cookies() -> None:
    assert validate_dvwa_cookie(GOOD_COOKIE) == GOOD_COOKIE


def test_boolean_detector_confirms_only_expected_true_false_differential(monkeypatch) -> None:
    from swarm.engines.sql import dvwa

    responses = [
        (200, b"First name: admin<br />Surname: admin"),
        (200, b"First name: admin<br />Surname: admin"),
        (200, b"No rows returned"),
    ]

    class FakeClient:
        def __init__(self, _settings):
            self.index = 0

        def get(self, _scope, _identifier, _cookie):
            status, body = responses[self.index]
            self.index += 1
            return LocalLabResponse(
                requested_url="http://127.0.0.1:80/dvwa/vulnerabilities/sqli/",
                status_code=status,
                duration_ms=2,
                response_bytes=len(body),
                body_sha256="a" * 64,
                body=body,
            )

    monkeypatch.setattr(dvwa, "LocalLabHttpClient", FakeClient)
    completed = []
    result = DvwaBooleanSqliDetector(Settings()).assess(
        LocalLabScope.from_target_url("http://127.0.0.1/dvwa"),
        GOOD_COOKIE,
        result_callback=lambda name, response, rows: completed.append((name, response.status_code, rows)),
    )
    assert completed == [("baseline", 200, 1), ("boolean_true", 200, 1), ("boolean_false", 200, 0)]
    assert result.vulnerable is True
    assert result.confidence == 0.95
    assert [item.result_rows for item in result.observations] == [1, 1, 0]
    assert [item.payload for item in result.observations] == [
        "1", "1' AND '1'='1", "1' AND '1'='2"
    ]


def test_dvwa_assessment_persists_finding_and_sanitized_evidence(monkeypatch, tmp_path) -> None:
    class FakeDetector:
        def __init__(self, _settings):
            pass

        def assess(self, scope, _cookie, progress_callback=None, result_callback=None):
            observations = []
            checks = (
                ("baseline", "1", 1),
                ("boolean_true", "1' AND '1'='1", 1),
                ("boolean_false", "1' AND '1'='2", 0),
            )
            for name, value, rows in checks:
                body = b"First name: lab<br />Surname: user" if rows else b"No rows"
                response = LocalLabResponse(
                    requested_url=scope.request_url(value),
                    status_code=200,
                    duration_ms=3,
                    response_bytes=len(body),
                    body_sha256="b" * 64,
                    body=body,
                )
                if progress_callback is not None:
                    progress_callback(name, value, scope.endpoint_path)
                observations.append(DvwaTestObservation(name, response, rows, value))
            return DvwaSqliResult(
                vulnerable=True,
                confidence=0.95,
                summary="Controlled boolean differential confirmed.",
                observations=tuple(observations),
            )

    monkeypatch.setattr(dvwa_assessment, "DvwaBooleanSqliDetector", FakeDetector)
    settings = Settings(database_path=tmp_path / "swarm.db")
    database = Database(settings)
    database.create_schema_for_tests()
    try:
        outcome = run_dvwa_sqli_assessment(
            database,
            settings,
            target_url="http://127.0.0.1/dvwa",
            authorization_note="Owned local DVWA lab for controlled testing",
            confirmed_authorization=True,
            cookie_header=GOOD_COOKIE,
        )
        assert outcome.finding_id is not None
        with database.sessions() as session:
            findings = session.scalars(select(SecurityFinding)).all()
            observations = session.scalars(select(HttpObservation)).all()
            authorizations = session.scalars(select(AuthorizationGrant)).all()
            assert len(findings) == 1
            assert findings[0].confidence == 95
            assert findings[0].parameter == "id"
            assert len(observations) == 3
            assert len(authorizations) == 1
            evidence = json.loads(findings[0].evidence_json)
            assert [item["test"] for item in evidence] == [
                "baseline", "boolean_true", "boolean_false"
            ]
            assert GOOD_COOKIE not in findings[0].evidence_json
            assert [item["payload"] for item in evidence] == [
                "1", "1' AND '1'='1", "1' AND '1'='2"
            ]
            assert all(item["endpoint"] == "/dvwa/vulnerabilities/sqli/" for item in evidence)
            assert all(item["method"] == "GET" and item["parameter"] == "id" for item in evidence)
            assert all(item["request_url"].startswith("http://127.0.0.1:80/dvwa/vulnerabilities/sqli/") for item in evidence)
    finally:
        database.close()


def test_dvwa_assessment_requires_explicit_authorization(tmp_path) -> None:
    settings = Settings(database_path=tmp_path / "swarm.db")
    database = Database(settings)
    database.create_schema_for_tests()
    try:
        with pytest.raises(PermissionError):
            run_dvwa_sqli_assessment(
                database,
                settings,
                target_url="http://127.0.0.1/dvwa",
                authorization_note="Owned local DVWA lab for testing",
                confirmed_authorization=False,
                cookie_header=GOOD_COOKIE,
            )
    finally:
        database.close()



def test_worker_payload_parser_rejects_modified_payload_and_accepts_exact_payloads() -> None:
    from swarm.core.dvwa_assessment import result_from_worker_payload
    from swarm.security.local_lab import LocalLabScope

    scope = LocalLabScope.from_target_url("http://127.0.0.1/dvwa")
    cases = (
        ("baseline", "1", 1),
        ("boolean_true", "1' AND '1'='1", 1),
        ("boolean_false", "1' AND '1'='2", 0),
    )
    payload = {
        "vulnerable": True,
        "confidence": 0.95,
        "summary": "Controlled boolean differential confirmed.",
        "observations": [
            {
                "test_name": name,
                "payload": value,
                "requested_url": scope.request_url(value),
                "status_code": 200,
                "duration_ms": 10,
                "response_bytes": 100,
                "body_sha256": "c" * 64,
                "result_rows": rows,
            }
            for name, value, rows in cases
        ],
    }
    parsed = result_from_worker_payload(payload)
    assert [item.payload for item in parsed.observations] == [value for _, value, _ in cases]

    payload["observations"][1]["payload"] = "1 OR 1=1"
    with pytest.raises(ValueError, match="invalid observation metadata"):
        result_from_worker_payload(payload)
