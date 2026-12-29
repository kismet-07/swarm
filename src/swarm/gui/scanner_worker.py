"""Spawned worker for the general website scanner.

The worker performs network I/O only. It never opens or writes the database.
Only bounded, body-free metadata crosses the process boundary.
"""
from __future__ import annotations

from typing import Any
from threading import Thread
import json
import re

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
    stage = "worker_initialization"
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

        from swarm.engines.scanner.engine import _active_get_boolean_finding, _active_get_error_finding
        detection_findings = []
        detection_limits = {"parameters": 0, "requests": 0}
        pending_detection_jobs: list[tuple[str, Any, tuple[tuple[str, str], ...]]] = []
        pending_detection_keys: set[tuple[str, tuple[str, ...]]] = set()
        max_detection_inputs = 10000

        def publish_detection(url, baseline, pairs):
            # Worker 1 only records bounded work descriptions. Worker 2 is not
            # started until run_website_scan has returned successfully.
            normalized_pairs = tuple((str(name), str(value)) for name, value in pairs[:256])
            key = (url, tuple(name for name, _value in normalized_pairs))
            if key in pending_detection_keys:
                return
            current_count = sum(len(item[2]) for item in pending_detection_jobs)
            if current_count + len(normalized_pairs) > max_detection_inputs:
                event_queue.put({"type": "detection_skipped", "reason": "discovery_input_limit"})
                return
            pending_detection_keys.add(key)
            pending_detection_jobs.append((url, baseline, normalized_pairs))

        event_queue.put({"type": "worker_stage", "worker": "discovery", "state": "running"})

        stage = "crawl_and_assessment"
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
            detection_callback=publish_detection,
        )
        event_queue.put({"type": "worker_stage", "worker": "discovery", "state": "completed"})
        max_detection_parameters = 50
        max_detection_requests = 400
        detection_inputs = []
        seen_detection_inputs = set()
        for input_url, input_baseline, input_pairs in pending_detection_jobs:
            for input_parameter, input_value in input_pairs:
                input_key = (input_url, input_parameter)
                if input_key in seen_detection_inputs:
                    continue
                seen_detection_inputs.add(input_key)
                name = input_parameter.lower()
                if name == 'id' or name.endswith('_id') or name in {'item', 'product', 'user', 'category'}:
                    name_priority = 0
                elif name in {'q', 'query', 'search', 'term', 'page', 'sort', 'filter', 'keyword'}:
                    name_priority = 1
                else:
                    name_priority = 2
                value_priority = 0 if input_value.isdigit() else 1
                detection_inputs.append((name_priority, value_priority, input_url, input_baseline, input_parameter, input_value))
        detection_inputs.sort(key=lambda item: (item[0], item[1], item[2], item[4]))
        detection_total = len(detection_inputs)
        event_queue.put({"type": "worker_stage", "worker": "detection", "state": "running", "total_inputs": detection_total})
        def detection_worker() -> None:
            processed = 0
            checked = 0
            skipped_unsupported = 0
            skipped_budget = 0
            failed = 0
            def report_progress() -> None:
                event_queue.put({"type": "detection_progress", "done": processed, "total": detection_total})
            def publish_candidate(finding) -> None:
                detection_findings.append(finding)
                event_queue.put({
                    "type": "detection_candidate",
                    "vulnerability_type": finding.vulnerability_type,
                    "title": finding.title[:200], "severity": finding.severity,
                    "confidence": finding.confidence, "endpoint": finding.endpoint[:2048],
                    "parameter": finding.parameter[:128], "summary": finding.summary[:2000],
                    "evidence_json": finding.evidence_json[:4096],
                })
            for index, (_name_priority, _value_priority, url, baseline, parameter, value) in enumerate(detection_inputs):
                if (not value or len(value) > 128 or not value.isascii()
                        or re.search(r"(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential)", parameter)):
                    skipped_unsupported += 1
                    processed += 1
                    report_progress()
                    continue
                if checked >= max_detection_parameters or detection_limits["requests"] + 8 > max_detection_requests:
                    skipped_budget = detection_total - index
                    processed = detection_total
                    report_progress()
                    break
                checked += 1
                detection_limits["parameters"] = checked
                detection_limits["requests"] += 8
                event_queue.put({"type": "detection_started", "method": "GET", "parameter": parameter})
                def report_probe(method, name, payload, condition, repetition, status):
                    technique = "error" if condition.startswith("error_") else "boolean"
                    event_queue.put({"type": "detection_probe", "technique": technique, "repetition": repetition, "status": status})
                try:
                    error_finding = _active_get_error_finding(target, url, parameter, baseline, settings, cookie_header, payload_callback=report_probe)
                    boolean_finding = _active_get_boolean_finding(target, url, parameter, baseline, settings, cookie_header, payload_callback=report_probe)
                except Exception:
                    failed += 1
                    processed += 1
                    event_queue.put({"type": "detection_failed", "error_type": "DetectionError"})
                    report_progress()
                    continue
                if error_finding is not None:
                    publish_candidate(error_finding)
                if boolean_finding is not None:
                    publish_candidate(boolean_finding)
                if error_finding is None and boolean_finding is None:
                    event_queue.put({"type": "detection_finished", "parameter": parameter, "result": "no_signal"})
                processed += 1
                report_progress()
            event_queue.put({
                "type": "detection_summary", "total": detection_total, "checked": checked,
                "skipped_unsupported": skipped_unsupported, "skipped_budget": skipped_budget,
                "failed": failed, "request_budget": max_detection_requests,
            })
        detector = Thread(target=detection_worker, name="swarm-worker-2-detection", daemon=True)
        detector.start()
        # Do not publish completion while Worker 2 is still running.
        # Bounded HTTP timeouts and process-level cancellation govern this phase.
        detector.join()
        event_queue.put({"type": "worker_stage", "worker": "detection", "state": "completed"})
        result = result.__class__(
            target_url=result.target_url, observations=result.observations,
            findings=tuple((*result.findings, *detection_findings)),
            discovered_urls=result.discovered_urls,
            skipped_out_of_scope=result.skipped_out_of_scope,
            get_parameters=result.get_parameters, post_parameters=result.post_parameters,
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

        stage = "serialize_scan_result"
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
        # ValueError messages in this worker are bounded, application-authored
        # validation details; never forward arbitrary exception text that could
        # contain request URLs, credentials, or response content.
        reason = str(exc)[:240] if isinstance(exc, ValueError) else ""
        event_queue.put({
            "type": "error",
            "error_type": type(exc).__name__,
            "stage": stage,
            "reason": reason,
        })
    finally:
        cookie_header = ""



def sqli_assessment_process_entry(
    event_queue: Any, settings_data: dict[str, Any], target_url: str,
    max_pages: int = 1, credential_receiver: Any = None,
    start_url: str | None = None, parameter: str = "",
) -> None:
    """Run the independent SQLi engine against one discovered GET parameter."""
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
        from swarm.engines.scanner.engine import fetch_scanner_observation
        from swarm.engines.sql.engine import assess_get_parameter
        from swarm.engines.sql.signals import analyze_sql_error_signals
        from swarm.engines.sql.dbms import fingerprint_from_signals

        baseline = fetch_scanner_observation(target, start_url, settings, cookie_header)
        fingerprint = fingerprint_from_signals(
            analyze_sql_error_signals(baseline.body.decode("utf-8", errors="replace")).signals
        )
        event_queue.put({"type": "sqli_dbms", "name": fingerprint.display_name,
                         "confidence": fingerprint.confidence})
        def request(url: str):
            return fetch_scanner_observation(target, url, settings, cookie_header)
        def report(technique: str, payload: str, repetition: int, status: int):
            event_queue.put({"type": "sqli_probe", "technique": technique,
                             "repetition": repetition, "status": status})
        result = assess_get_parameter(start_url, parameter, baseline, request,
                                      dbms=fingerprint.key, payload_callback=report)
        event_queue.put({"type": "sqli_dbms", "name": result.fingerprint if result.fingerprint != "Not identified" else fingerprint.display_name,
                         "confidence": result.fingerprint_confidence if result.fingerprint_confidence != "unknown" else fingerprint.confidence})
        detection_by_technique = {
            "boolean": ("active_boolean_differential",),
            "error": ("active_error_signal",),
            "time": ("active_time_delay",),
            "union": ("active_union_marker",),
            "enumeration": ("dbms_version_metadata", "dbms_database_metadata"),
        }
        for item in result.payload_events:
            detections = detection_by_technique[item["technique"]]
            if any(any(detection in finding.evidence_json for detection in detections) for finding in result.findings):
                event_queue.put({"type": "sqli_payload_evidence", "method": "GET",
                    "parameter": parameter, "payload": item["payload"],
                    "condition": item["technique"], "repetition": item["repetition"],
                    "status": item["status"]})
        event_queue.put({
            "type": "completed", "target_url": target.target_url, "skipped_out_of_scope": 0,
            "observations": [{"url": baseline.url, "status_code": baseline.status_code,
                "duration_ms": baseline.duration_ms, "response_bytes": baseline.response_bytes,
                "body_sha256": baseline.body_sha256}],
            "get_parameters": [], "post_parameters": [],
            "findings": [{"vulnerability_type": f.vulnerability_type, "title": f.title,
                "severity": f.severity, "confidence": f.confidence, "endpoint": f.endpoint,
                "parameter": f.parameter, "summary": f.summary, "evidence_json": f.evidence_json}
                for f in result.findings],
        })
    except Exception as exc:
        event_queue.put({"type": "error", "error_type": type(exc).__name__})
    finally:
        cookie_header = ""
