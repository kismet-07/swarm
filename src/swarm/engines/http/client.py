"""Conservative HTTP transport for the first authorized lab probe."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

import httpx

from swarm.config import Settings
from swarm.security.scope import TargetScope


@dataclass(frozen=True)
class HttpProbeResult:
    requested_url: str
    method: str
    status_code: int
    duration_ms: int
    response_bytes: int
    body_sha256: str


class HttpAssessmentClient:
    """GET-only initial transport; redirects, proxies, and compression are disabled."""

    def __init__(self, settings: Settings) -> None:
        self._timeout = settings.http_timeout_seconds
        self._max_response_bytes = settings.max_response_bytes

    def probe(self, scope: TargetScope) -> HttpProbeResult:
        scope.validate_request_url(scope.target_url)
        started = time.monotonic()
        with httpx.Client(
            timeout=self._timeout,
            verify=True,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
        ) as client:
            with client.stream(
                "GET",
                scope.target_url,
                headers={
                    "User-Agent": "SWARM-LabProbe/0.1",
                    "Accept-Encoding": "identity",
                },
            ) as response:
                body = bytearray()
                for chunk in response.iter_raw():
                    remaining = self._max_response_bytes - len(body)
                    if remaining <= 0:
                        break
                    body.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        break
                elapsed = round((time.monotonic() - started) * 1000)
                return HttpProbeResult(
                    requested_url=scope.target_url,
                    method="GET",
                    status_code=response.status_code,
                    duration_ms=elapsed,
                    response_bytes=len(body),
                    body_sha256=hashlib.sha256(body).hexdigest(),
                )
