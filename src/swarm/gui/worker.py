"""Isolated process entry point for network-only DVWA SQLi checks."""

from __future__ import annotations

from typing import Any

from swarm.config import Settings
from swarm.core.dvwa_assessment import run_dvwa_sqli_probe


def assessment_process_entry(
    result_queue: Any,
    settings_data: dict[str, Any],
    target_url: str,
    cookie_header: str,
) -> None:
    """Run network checks and return bounded metadata without database access."""
    try:
        settings = Settings(**settings_data)
        result = run_dvwa_sqli_probe(
            settings,
            target_url=target_url,
            cookie_header=cookie_header,
        )
        result_queue.put(
            {
                "ok": True,
                "vulnerable": result.vulnerable,
                "confidence": result.confidence,
                "summary": result.summary,
                "observations": [
                    {
                        "test_name": item.test_name,
                        "requested_url": item.response.requested_url,
                        "status_code": item.response.status_code,
                        "duration_ms": item.response.duration_ms,
                        "response_bytes": item.response.response_bytes,
                        "body_sha256": item.response.body_sha256,
                        "result_rows": item.result_rows,
                    }
                    for item in result.observations
                ],
            }
        )
    except Exception as exc:
        # Do not forward exception text: it may contain request or credential data.
        result_queue.put({"ok": False, "error_type": type(exc).__name__})
