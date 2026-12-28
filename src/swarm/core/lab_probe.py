"""Core-owned orchestration and persistence for a single lab HTTP probe."""

from __future__ import annotations

from dataclasses import dataclass

from swarm.config import Settings
from swarm.engines.http.client import HttpAssessmentClient, HttpProbeResult
from swarm.security.scope import TargetScope
from swarm.storage.database import Database
from swarm.storage.models import AuthorizationGrant, HttpObservation, Project, Target


@dataclass(frozen=True)
class LabProbeOutcome:
    project_id: str
    target_id: str
    authorization_id: str
    observation_id: str
    result: HttpProbeResult


def run_authorized_lab_probe(
    database: Database,
    settings: Settings,
    *,
    target_url: str,
    authorization_note: str,
    confirmed_authorization: bool,
) -> LabProbeOutcome:
    """Validate explicit authorization, perform one GET, and persist metadata only."""
    if not confirmed_authorization:
        raise PermissionError("Explicit authorization confirmation is required.")
    note = authorization_note.strip()
    if len(note) < 12:
        raise ValueError("Authorization note must contain at least 12 characters.")

    scope = TargetScope.from_target_url(target_url)
    result = HttpAssessmentClient(settings).probe(scope)

    with database.sessions.begin() as session:
        project = Project(name="Lab assessment")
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
        observation = HttpObservation(
            target_id=target.id,
            authorization_id=authorization.id,
            method=result.method,
            requested_url=result.requested_url,
            status_code=result.status_code,
            duration_ms=result.duration_ms,
            response_bytes=result.response_bytes,
            body_sha256=result.body_sha256,
        )
        session.add(observation)
        session.flush()
        return LabProbeOutcome(
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            observation_id=observation.id,
            result=result,
        )
