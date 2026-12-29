"""Spawned worker for the general website scanner.

The worker performs network I/O only. It never opens or writes the database.
Only bounded, body-free metadata crosses the process boundary.
"""
from __future__ import annotations

from typing import Any
import json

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

        observed_payloads: list[dict[str, Any]] = []

        def report_payload(method: str, parameter: str, payload: str, condition: str, repetition: int, status_code: int) -> None:
            # Payloads remain in worker memory until the final result is known.
            observed_payloads.append({
                "method": method, "parameter": parameter, "payload": payload,
                "condition": condition, "repetition": repetition, "status": status_code,
            })
            event_queue.put({
                "type": "sqli_probe",
                "technique": "boolean" if condition in {"true", "false"} else "error",
                "repetition": repetition, "status": status_code,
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
        confirmed_boolean = any(
            finding.vulnerability_type == "sql_injection"
            and '"detection":"active_boolean_differential"' in finding.evidence_json
            for finding in result.findings
        )
        if confirmed_boolean:
            for item in observed_payloads:
                if item["condition"] in {"true", "false"}:
                    event_queue.put({"type": "sqli_payload_evidence", **item})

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


def sqli_assessment_process_entry(
    event_queue: Any,
    settings_data: dict[str, Any],
    target_url: str,
    max_pages: int = 1,
    credential_receiver: Any = None,
    start_url: str | None = None,
    parameter: str = "",
) -> None:
    """Assess one observed GET parameter without invoking the site crawler."""
    cookie_header = ""
    try:
        if credential_receiver is not None:
            try:
                cookie_header = credential_receiver.recv()
            finally:
                credential_receiver.close()
        if not start_url or not parameter:
            raise ValueError("Missing selected SQLi endpoint or parameter.")
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)
        from swarm.engines.scanner.engine import (
            _active_get_boolean_finding,
            _active_get_error_finding,
            _fetch,
        )

        from swarm.engines.sql.dbms import fingerprint_from_signals, DBMS_PROFILES
        from swarm.engines.sql.signals import analyze_sql_error_signals
        used_payloads = []

        def report_payload(method, name, payload, condition, repetition, status_code):
            used_payloads.append({
                "method": method, "parameter": name, "payload": payload,
                "condition": condition, "repetition": repetition, "status": status_code,
            })
            event_queue.put({
                "type": "sqli_probe",
                "technique": "boolean" if condition in {"true", "false"} else "error",
                "repetition": repetition, "status": status_code,
            })

        event_queue.put({"type": "request_started", "url": start_url[:2048]})
        baseline = _fetch(target, start_url, settings, cookie_header)
        event_queue.put({
            "type": "progress", "done": 1, "maximum": 1,
            "url": start_url[:2048], "status": baseline.status_code,
        })
        baseline_signals = analyze_sql_error_signals(baseline.body.decode("utf-8", errors="replace")).signals
        fingerprint = fingerprint_from_signals(baseline_signals)
        event_queue.put({"type": "sqli_dbms", "name": fingerprint.display_name, "confidence": fingerprint.confidence})
        event_queue.put({"type": "sqli_stage", "message": "Running boolean-based compatibility checks"})
        findings = []
        boolean_finding = _active_get_boolean_finding(
            target, start_url, parameter, baseline, settings,
            cookie_header, payload_callback=report_payload,
        )
        if boolean_finding is not None:
            findings.append(boolean_finding)
        event_queue.put({"type": "sqli_stage", "message": "Checking database-specific error signatures"})
        error_finding = _active_get_error_finding(
            target, start_url, parameter, baseline, settings,
            cookie_header, payload_callback=report_payload,
        )
        if error_finding is not None:
            findings.append(error_finding)
            try:
                evidence = json.loads(error_finding.evidence_json)
                vendors = {x.get("vendor") for x in evidence.get("dbms_signals", [])}
                if len(vendors) == 1:
                    profile = DBMS_PROFILES.get(next(iter(vendors)))
                    if profile:
                        event_queue.put({"type": "sqli_dbms", "name": profile.display_name, "confidence": "probable"})
            except (TypeError, ValueError, KeyError):
                pass
        if boolean_finding is not None:
            for item in used_payloads:
                if item["condition"] in {"true", "false"}:
                    event_queue.put({"type": "sqli_payload_evidence", **item})
        event_queue.put({
            "type": "completed",
            "target_url": target.target_url,
            "skipped_out_of_scope": 0,
            "observations": [{
                "url": baseline.url,
                "status_code": baseline.status_code,
                "duration_ms": baseline.duration_ms,
                "response_bytes": baseline.response_bytes,
                "body_sha256": baseline.body_sha256,
            }],
            "get_parameters": [],
            "post_parameters": [],
            "findings": [{
                "vulnerability_type": finding.vulnerability_type,
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "endpoint": finding.endpoint,
                "parameter": finding.parameter,
                "summary": finding.summary,
                "evidence_json": finding.evidence_json,
            } for finding in findings],
        })
    except Exception as exc:
        event_queue.put({"type": "error", "error_type": type(exc).__name__})
    finally:
        cookie_header = ""
