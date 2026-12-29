"""Spawned worker for the general website scanner.

The worker performs network I/O only. It never opens or writes the database.
Only bounded, body-free metadata crosses the process boundary.
"""
from __future__ import annotations

from typing import Any

from swarm.config import Settings
from swarm.engines.scanner import run_website_scan
from swarm.security.scanner_scope import ScannerTarget


def scanner_process_entry(
    event_queue: Any,
    settings_data: dict[str, Any],
    target_url: str,
    max_pages: int = 250,
    credential_receiver: Any = None,
    start_url: str | None = None,
) -> None:
    cookie_header = ""
    try:
        if credential_receiver is not None:
            try:
                cookie_header = credential_receiver.recv()
            finally:
                credential_receiver.close()
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)

        def report_request_started(url: str) -> None:
            event_queue.put({
                "type": "request_started",
                "url": url[:2048],
            })

        def report_candidate(method: str, url: str, parameters: tuple[str, ...]) -> None:
            event_queue.put({
                "type": "candidate",
                "method": method[:10],
                "url": url[:2048],
                "parameters": [name[:256] for name in parameters[:256]],
            })

        def report_payload(method: str, parameter: str, payload: str, condition: str, repetition: int, status_code: int) -> None:
            event_queue.put({
                "type": "sqli_payload",
                "method": method[:10],
                "parameter": parameter[:128],
                "payload": payload[:256],
                "condition": condition[:10],
                "repetition": repetition,
                "status": status_code,
            })

        def report_progress(done: int, maximum: int, url: str, status: int) -> None:
            event_queue.put({
                "type": "progress",
                "done": done,
                "maximum": maximum,
                "url": url[:2048],
                "status": status,
            })

        result = run_website_scan(
            settings,
            target,
            max_pages=max_pages,
            progress_callback=report_progress,
            request_callback=report_request_started,
            candidate_callback=report_candidate,
            cookie_header=cookie_header,
            start_url=start_url,
            payload_callback=report_payload,
        )
        event_queue.put({
            "type": "completed",
            "target_url": result.target_url,
            "skipped_out_of_scope": result.skipped_out_of_scope,
            "observations": [
                {
                    "url": item.url,
                    "status_code": item.status_code,
                    "duration_ms": item.duration_ms,
                    "response_bytes": item.response_bytes,
                    "body_sha256": item.body_sha256,
                }
                for item in result.observations
            ],
            "get_parameters": [
                {"endpoint": item.endpoint, "parameter": item.parameter, "source": item.source}
                for item in result.get_parameters
            ],
            "post_parameters": [
                {
                    "endpoint": item.endpoint, "parameter": item.parameter,
                    "source": item.source, "location": item.location,
                    "input_type": item.input_type,
                }
                for item in result.post_parameters
            ],
            "findings": [
                {
                    "vulnerability_type": item.vulnerability_type,
                    "title": item.title,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "endpoint": item.endpoint,
                    "parameter": item.parameter,
                    "summary": item.summary,
                    "evidence_json": item.evidence_json,
                }
                for item in result.findings
            ],
        })
    except Exception as exc:
        event_queue.put({"type": "error", "error_type": type(exc).__name__})
    finally:
        cookie_header = ""
