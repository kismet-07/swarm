"""Core orchestration and persistence for the authorized local DVWA SQLi assessment."""

from __future__ import annotations

import json
from dataclasses import dataclass

from swarm.config import Settings
from swarm.engines.sql.dvwa import DvwaBooleanSqliDetector, DvwaSqliResult
from swarm.security.local_lab import LocalLabScope, validate_dvwa_cookie
from swarm.storage.database import Database
from swarm.storage.models import (
    AuthorizationGrant,
    HttpObservation,
    Project,
    SecurityFinding,
    Target,
)


@dataclass(frozen=True)
class DvwaAssessmentOutcome:
    project_id: str
    target_id: str
    authorization_id: str
    finding_id: str | None
    result: DvwaSqliResult


def run_dvwa_sqli_assessment(
    database: Database,
    settings: Settings,
    *,
    target_url: str,
    authorization_note: str,
    confirmed_authorization: bool,
    cookie_header: str,
) -> DvwaAssessmentOutcome:
    """Authorize one fixed local DVWA endpoint, run three checks, and persist results."""
    if not confirmed_authorization:
        raise PermissionError("Explicit authorization confirmation is required.")
    note = authorization_note.strip()
    if len(note) < 12:
        raise ValueError("Authorization note must contain at least 12 characters.")
    safe_cookie = validate_dvwa_cookie(cookie_header)
    scope = LocalLabScope.from_target_url(target_url)

    # Persist the authorization before any network activity.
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
        project_id, target_id, authorization_id = project.id, target.id, authorization.id

    result = DvwaBooleanSqliDetector(settings).assess(scope, safe_cookie)
    finding_id: str | None = None

    with database.sessions.begin() as session:
        evidence_items: list[dict[str, object]] = []
        for item in result.observations:
            response = item.response
            observation = HttpObservation(
                target_id=target_id,
                authorization_id=authorization_id,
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
                target_id=target_id,
                authorization_id=authorization_id,
                vulnerability_type="sql_injection",
                title="Boolean-based SQL injection in DVWA SQLi id parameter",
                severity="high",
                confidence=round(result.confidence * 100),
                endpoint=scope.endpoint_path,
                parameter="id",
                summary=result.summary,
                evidence_json=json.dumps(evidence_items, separators=(",", ":"), sort_keys=True),
            )
            session.add(finding)
            session.flush()
            finding_id = finding.id

    return DvwaAssessmentOutcome(
        project_id=project_id,
        target_id=target_id,
        authorization_id=authorization_id,
        finding_id=finding_id,
        result=result,
    )
