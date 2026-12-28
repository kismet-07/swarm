"""Bounded boolean-based SQL injection verification for DVWA Low security."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from swarm.config import Settings
from swarm.security.local_lab import LocalLabHttpClient, LocalLabResponse, LocalLabScope


# Canonical test values are module-level so Core validation does not depend on
# a detector class that tests or adapters may replace.
DVWA_BOOLEAN_BASELINE = "1"
DVWA_BOOLEAN_TRUE = "1' AND '1'='1"
DVWA_BOOLEAN_FALSE = "1' AND '1'='2"


@dataclass(frozen=True)
class DvwaTestObservation:
    test_name: str
    response: LocalLabResponse
    result_rows: int
    payload: str


@dataclass(frozen=True)
class DvwaSqliResult:
    vulnerable: bool
    confidence: float
    summary: str
    observations: tuple[DvwaTestObservation, ...]


class DvwaBooleanSqliDetector:
    """Run three fixed, non-destructive boolean checks against DVWA's SQLi page."""

    BASELINE = DVWA_BOOLEAN_BASELINE
    TRUE_CONDITION = DVWA_BOOLEAN_TRUE
    FALSE_CONDITION = DVWA_BOOLEAN_FALSE

    def __init__(self, settings: Settings) -> None:
        self._client = LocalLabHttpClient(settings)

    def assess(
        self,
        scope: LocalLabScope,
        cookie_header: str,
        progress_callback: Callable[[str, str, str], None] | None = None,
        result_callback: Callable[[str, LocalLabResponse, int | None], None] | None = None,
    ) -> DvwaSqliResult:
        observations: list[DvwaTestObservation] = []
        tests = (
            ("baseline", self.BASELINE),
            ("boolean_true", self.TRUE_CONDITION),
            ("boolean_false", self.FALSE_CONDITION),
        )
        for index, (name, value) in enumerate(tests):
            if index:
                time.sleep(0.5)
            if progress_callback is not None:
                progress_callback(name, value, scope.endpoint_path)
            response = self._client.get(scope, value, cookie_header)
            rows = (
                response.body.count(b"First name:")
                if response.status_code == 200 and b"Surname:" in response.body
                else (0 if response.status_code == 200 else None)
            )
            if result_callback is not None:
                result_callback(name, response, rows)
            if response.status_code != 200:
                raise RuntimeError(
                    f"DVWA returned HTTP {response.status_code} for the {name} check; "
                    "verify login state and DVWA security level."
                )
            observations.append(
                DvwaTestObservation(test_name=name, response=response, result_rows=rows, payload=value)
            )

        baseline, true_case, false_case = observations
        confirmed = (
            baseline.result_rows > 0
            and true_case.result_rows == baseline.result_rows
            and false_case.result_rows == 0
        )
        if confirmed:
            summary = (
                "The baseline and true-condition requests returned the same result-row count, "
                "while the false-condition request returned no rows. This is consistent with "
                "boolean-based SQL injection in the DVWA SQLi id parameter."
            )
            confidence = 0.95
        else:
            summary = (
                "The three controlled responses did not satisfy the expected boolean-differential "
                "pattern. No SQL injection finding is confirmed."
            )
            confidence = 0.0
        return DvwaSqliResult(
            vulnerable=confirmed,
            confidence=confidence,
            summary=summary,
            observations=tuple(observations),
        )
