"""Spawned network-only worker for the fixed local DVWA SQLi lab."""

from __future__ import annotations

from typing import Any

from swarm.config import Settings
from swarm.core.dvwa_assessment import run_dvwa_sqli_probe


def sqli_lab_process_entry(
    event_queue: Any,
    settings_data: dict[str, Any],
    target_url: str,
    cookie_connection: Any,
) -> None:
    """Run only the fixed local DVWA checks; never open or write the database."""
    try:
        settings = Settings(**settings_data)
        cookie_header = cookie_connection.recv()
        cookie_connection.close()

        def report_test(test_name: str, payload: str, endpoint: str) -> None:
            event_queue.put({
                "type": "test_started",
                "test_name": test_name,
                "payload": payload,
                "method": "GET",
                "endpoint": endpoint,
                "parameter": "id",
                "parameter_location": "query",
            })

        def report_result(test_name: str, response, result_rows: int | None) -> None:
            event_queue.put({
                "type": "test_completed",
                "test_name": test_name,
                "status_code": response.status_code,
                "duration_ms": response.duration_ms,
                "response_bytes": response.response_bytes,
                "body_sha256": response.body_sha256,
                "result_rows": result_rows,
            })

        result = run_dvwa_sqli_probe(
            settings,
            target_url=target_url,
            cookie_header=cookie_header,
            progress_callback=report_test,
            result_callback=report_result,
        )
        event_queue.put({
            "type": "completed",
            "vulnerable": result.vulnerable,
            "confidence": result.confidence,
            "summary": result.summary,
            "observations": [
                {
                    "test_name": item.test_name,
                    "payload": item.payload,
                    "requested_url": item.response.requested_url,
                    "status_code": item.response.status_code,
                    "duration_ms": item.response.duration_ms,
                    "response_bytes": item.response.response_bytes,
                    "body_sha256": item.response.body_sha256,
                    "result_rows": item.result_rows,
                }
                for item in result.observations
            ],
        })
    except Exception as exc:
        event_queue.put({"type": "error", "error_type": type(exc).__name__})
