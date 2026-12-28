"""Core authorization, orchestration, and persistence for local DVWA SQLi checks."""

from __future__ import annotations

import json
from dataclasses import dataclass

from swarm.config import Settings
from swarm.engines.sql.dvwa import (
    DVWA_BOOLEAN_BASELINE,
    DVWA_BOOLEAN_FALSE,
    DVWA_BOOLEAN_TRUE,
    DvwaBooleanSqliDetector,
    DvwaSqliResult,
    DvwaTestObservation,
)
from swarm.security.local_lab import (
    LocalLabResponse,
    LocalLabScope,
    validate_dvwa_cookie,
)
from swarm.storage.database import Database
from swarm.storage.models import (
    AuthorizationGrant,
    HttpObservation,
    Project,
    SecurityFinding,
    Target,
)


@dataclass(frozen=True)
class DvwaAssessmentContext:
    """Core-created records that authorize and own one local lab assessment."""

    project_id: str
    target_id: str
    authorization_id: str
    target_url: str


@dataclass(frozen=True)
class DvwaAssessmentOutcome:
    project_id: str
    target_id: str
    authorization_id: str
    finding_id: str | None
    result: DvwaSqliResult


def prepare_dvwa_assessment(
    database: Database,
    *,
    target_url: str,
    authorization_note: str,
    confirmed_authorization: bool,
) -> DvwaAssessmentContext:
    """Validate scope and persist an explicit authorization before network activity."""
    if not confirmed_authorization:
        raise PermissionError("Explicit authorization confirmation is required.")
    note = authorization_note.strip()
    if not 12 <= len(note) <= 2000:
        raise ValueError("Authorization note must contain between 12 and 2000 characters.")
    scope = LocalLabScope.from_target_url(target_url)

    with database.sessions.begin() as session:
        project = Project(name="SWARM DVWA local lab")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url=scope.target_url)
        session.add(target)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target.id,
            authorization_note=note,
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        return DvwaAssessmentContext(
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            target_url=scope.target_url,
        )


def run_dvwa_sqli_probe(
    settings: Settings,
    *,
    target_url: str,
    cookie_header: str,
    progress_callback=None,
    result_callback=None,
) -> DvwaSqliResult:
    """Execute the fixed local DVWA network checks without touching the database."""
    scope = LocalLabScope.from_target_url(target_url)
    safe_cookie = validate_dvwa_cookie(cookie_header)
    return DvwaBooleanSqliDetector(settings).assess(
        scope,
        safe_cookie,
        progress_callback=progress_callback,
        result_callback=result_callback,
    )


def persist_dvwa_sqli_result(
    database: Database,
    context: DvwaAssessmentContext,
    result: DvwaSqliResult,
) -> DvwaAssessmentOutcome:
    """Persist sanitized worker output. Only the Core process should call this."""
    scope = LocalLabScope.from_target_url(context.target_url)
    finding_id: str | None = None

    expected_names = ("baseline", "boolean_true", "boolean_false")
    expected_urls = {
        "baseline": scope.request_url(DVWA_BOOLEAN_BASELINE),
        "boolean_true": scope.request_url(DVWA_BOOLEAN_TRUE),
        "boolean_false": scope.request_url(DVWA_BOOLEAN_FALSE),
    }
    if tuple(item.test_name for item in result.observations) != expected_names:
        raise ValueError("Assessment result does not contain the three expected checks.")
    expected_vulnerable = (
        result.observations[0].result_rows > 0
        and result.observations[1].result_rows == result.observations[0].result_rows
        and result.observations[2].result_rows == 0
    )
    if result.vulnerable != expected_vulnerable:
        raise ValueError("Assessment result does not match its boolean observations.")
    if result.confidence != (0.95 if expected_vulnerable else 0.0):
        raise ValueError("Assessment confidence does not match the detector policy.")

    with database.sessions.begin() as session:
        target = session.get(Target, context.target_id)
        authorization = session.get(AuthorizationGrant, context.authorization_id)
        project = session.get(Project, context.project_id)
        if (
            target is None
            or authorization is None
            or project is None
            or target.project_id != project.id
            or target.base_url != context.target_url
            or authorization.target_id != target.id
            or not authorization.confirmed
        ):
            raise PermissionError("Assessment authorization context is invalid.")

        evidence_items: list[dict[str, object]] = []
        for expected_name, item in zip(expected_names, result.observations, strict=True):
            response = item.response
            expected_payloads = {
                "baseline": DVWA_BOOLEAN_BASELINE,
                "boolean_true": DVWA_BOOLEAN_TRUE,
                "boolean_false": DVWA_BOOLEAN_FALSE,
            }
            if item.payload != expected_payloads[expected_name]:
                raise ValueError("Assessment payload does not match the approved test case.")
            if (
                response.requested_url != expected_urls[expected_name]
                or response.status_code != 200
                or not 0 <= response.duration_ms <= 60_000
                or not 0 <= response.response_bytes <= 10_485_760
                or not isinstance(response.body_sha256, str)
                or len(response.body_sha256) != 64
                or any(char not in "0123456789abcdef" for char in response.body_sha256)
                or not 0 <= item.result_rows <= 100_000
            ):
                raise ValueError("Assessment observation metadata failed Core validation.")
            observation = HttpObservation(
                target_id=context.target_id,
                authorization_id=context.authorization_id,
                method="GET",
                requested_url=response.requested_url,
                status_code=response.status_code,
                duration_ms=response.duration_ms,
                response_bytes=response.response_bytes,
                body_sha256=response.body_sha256,
            )
            session.add(observation)
            session.flush()
            evidence_items.append(
                {
                    "test": item.test_name,
                    "payload": item.payload,
                    "method": "GET",
                    "endpoint": scope.endpoint_path,
                    "parameter": "id",
                    "parameter_location": "query",
                    "request_url": response.requested_url,
                    "observation_id": observation.id,
                    "status_code": response.status_code,
                    "duration_ms": response.duration_ms,
                    "response_bytes": response.response_bytes,
                    "body_sha256": response.body_sha256,
                    "result_rows": item.result_rows,
                }
            )

        if result.vulnerable:
            finding = SecurityFinding(
                target_id=context.target_id,
                authorization_id=context.authorization_id,
                vulnerability_type="sql_injection",
                title="Boolean-based SQL injection in DVWA SQLi id parameter",
                severity="high",
                confidence=round(result.confidence * 100),
                endpoint=scope.endpoint_path,
                parameter="id",
                summary=result.summary,
                evidence_json=json.dumps(
                    evidence_items, separators=(",", ":"), sort_keys=True
                ),
            )
            session.add(finding)
            session.flush()
            finding_id = finding.id

    return DvwaAssessmentOutcome(
        project_id=context.project_id,
        target_id=context.target_id,
        authorization_id=context.authorization_id,
        finding_id=finding_id,
        result=result,
    )


def result_from_worker_payload(payload: dict[str, object]) -> DvwaSqliResult:
    """Rebuild typed, body-free result metadata received over local worker IPC."""
    raw_observations = payload.get("observations")
    if not isinstance(raw_observations, list) or len(raw_observations) != 3:
        raise ValueError("Worker result must contain exactly three observations.")

    observations: list[DvwaTestObservation] = []
    expected_names = ("baseline", "boolean_true", "boolean_false")
    scope = LocalLabScope.from_target_url("http://127.0.0.1/dvwa")
    expected_urls = {
        "baseline": scope.request_url(DvwaBooleanSqliDetector.BASELINE),
        "boolean_true": scope.request_url(DvwaBooleanSqliDetector.TRUE_CONDITION),
        "boolean_false": scope.request_url(DvwaBooleanSqliDetector.FALSE_CONDITION),
    }
    for expected_name, raw in zip(expected_names, raw_observations, strict=True):
        if not isinstance(raw, dict) or raw.get("test_name") != expected_name:
            raise ValueError("Worker result contains an invalid check identity.")
        requested_url = raw.get("requested_url")
        status_code = raw.get("status_code")
        duration_ms = raw.get("duration_ms")
        response_bytes = raw.get("response_bytes")
        body_sha256 = raw.get("body_sha256")
        result_rows = raw.get("result_rows")
        expected_payloads = {
            "baseline": DVWA_BOOLEAN_BASELINE,
            "boolean_true": DVWA_BOOLEAN_TRUE,
            "boolean_false": DVWA_BOOLEAN_FALSE,
        }
        test_payload = raw.get("payload")
        if (
            not isinstance(requested_url, str)
            or requested_url != expected_urls[expected_name]
            or type(status_code) is not int
            or status_code != 200
            or type(duration_ms) is not int
            or not 0 <= duration_ms <= 60_000
            or type(response_bytes) is not int
            or not 0 <= response_bytes <= 10_485_760
            or not isinstance(body_sha256, str)
            or len(body_sha256) != 64
            or any(char not in "0123456789abcdef" for char in body_sha256)
            or test_payload != expected_payloads[expected_name]
            or type(result_rows) is not int
            or not 0 <= result_rows <= 100_000
        ):
            raise ValueError("Worker result contains invalid observation metadata.")
        response = LocalLabResponse(
            requested_url=requested_url,
            status_code=status_code,
            duration_ms=duration_ms,
            response_bytes=response_bytes,
            body_sha256=body_sha256,
            body=b"",
        )
        observations.append(
            DvwaTestObservation(
                test_name=expected_name,
                response=response,
                result_rows=result_rows,
                payload=str(test_payload),
            )
        )

    vulnerable = payload.get("vulnerable")
    confidence = payload.get("confidence")
    summary = payload.get("summary")
    if (
        not isinstance(vulnerable, bool)
        or not isinstance(confidence, (int, float))
        or not 0 <= confidence <= 1
        or not isinstance(summary, str)
        or len(summary) > 2000
    ):
        raise ValueError("Worker result summary is invalid.")
    expected_vulnerable = (
        observations[0].result_rows > 0
        and observations[1].result_rows == observations[0].result_rows
        and observations[2].result_rows == 0
    )
    if vulnerable != expected_vulnerable:
        raise ValueError("Worker vulnerability result does not match its observations.")
    if confidence != (0.95 if expected_vulnerable else 0.0):
        raise ValueError("Worker confidence does not match the fixed detector policy.")

    return DvwaSqliResult(
        vulnerable=vulnerable,
        confidence=float(confidence),
        summary=summary,
        observations=tuple(observations),
    )


def run_dvwa_sqli_assessment(
    database: Database,
    settings: Settings,
    *,
    target_url: str,
    authorization_note: str,
    confirmed_authorization: bool,
    cookie_header: str,
) -> DvwaAssessmentOutcome:
    """Synchronous CLI orchestration using the same Core and engine boundaries."""
    safe_cookie = validate_dvwa_cookie(cookie_header)
    context = prepare_dvwa_assessment(
        database,
        target_url=target_url,
        authorization_note=authorization_note,
        confirmed_authorization=confirmed_authorization,
    )
    result = run_dvwa_sqli_probe(
        settings,
        target_url=target_url,
        cookie_header=safe_cookie,
    )
    return persist_dvwa_sqli_result(database, context, result)
