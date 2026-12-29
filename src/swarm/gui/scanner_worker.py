"""Spawned worker for the general website scanner.

The worker performs network I/O only. It never opens or writes the database.
Only bounded, body-free metadata crosses the process boundary.
"""
from __future__ import annotations

from typing import Any
from threading import Thread
from urllib.parse import urlsplit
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
            # Never expose original request values in activity or evidence UI.
            suffixes = (
                " OR 1=1", " OR 1=2",
                "' OR '1'='1", "' OR '1'='2",
                "'", '"',
            )
            suffix = next((item for item in suffixes if payload.endswith(item)), "")
            safe_payload = "<redacted>" + suffix
            observed_payloads.append({
                "method": method, "parameter": parameter, "payload": safe_payload,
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

        from swarm.engines.scanner.engine import _active_get_boolean_finding, _active_get_error_finding, _active_post_findings
        detection_findings = []
        detection_limits = {"parameters": 0, "requests": 0}
        pending_detection_jobs: list[tuple[str, Any, tuple[tuple[str, str], ...]]] = []
        pending_detection_keys: set[tuple[str, tuple[str, ...]]] = set()
        pending_post_jobs: list[tuple[str, tuple[Any, ...]]] = []
        pending_post_keys: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
        max_detection_inputs = 10000

        def publish_detection(url, baseline, pairs):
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

        def publish_post_detection(url, _page_observation, parameters):
            safe_parameters = tuple(parameters[:256])
            signature = tuple((item.name, item.input_type) for item in safe_parameters)
            key = (url, signature)
            if key in pending_post_keys:
                return
            if sum(len(item[1]) for item in pending_post_jobs) + len(safe_parameters) > max_detection_inputs:
                event_queue.put({"type": "detection_skipped", "reason": "discovery_input_limit"})
                return
            pending_post_keys.add(key)
            pending_post_jobs.append((url, safe_parameters))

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
            post_detection_callback=publish_post_detection,
        )
        event_queue.put({"type": "worker_stage", "worker": "discovery", "state": "completed"})
        max_detection_parameters = 75
        max_detection_requests = 900
        detection_inputs = []
        seen_detection_inputs = set()
        def parameter_priority(name):
            normalized = name.lower()
            if normalized == 'id' or normalized.endswith('_id') or normalized in {'item', 'product', 'user', 'username', 'category', 'isbn', 'bookisbn'}:
                return 0
            if normalized in {'q', 'query', 'search', 'term', 'lookup', 'page', 'keyword'}:
                return 1
            return 2
        for input_url, input_baseline, input_pairs in pending_detection_jobs:
            for input_parameter, input_value in input_pairs:
                input_key = ('GET', input_url, input_parameter)
                if input_key in seen_detection_inputs:
                    continue
                seen_detection_inputs.add(input_key)
                value_priority = 0 if input_value.isdigit() else 1
                detection_inputs.append((parameter_priority(input_parameter), value_priority, 'GET', input_url, input_baseline, input_parameter, input_value, ()))
        for form_url, parameters in pending_post_jobs:
            base_pairs = []
            testable = []
            parameter_names = {item.name.lower() for item in parameters}
            if not (parameter_names & {'id', 'user_id', 'userid', 'username', 'search', 'q', 'query', 'lookup', 'product_id', 'item_id', 'isbn', 'bookisbn'}
                    or any(item.input_type == 'search' for item in parameters)):
                continue
            if parameter_names & {'delete', 'delete_account', 'purchase', 'checkout', 'transfer', 'confirm_purchase'}:
                continue
            for item in parameters:
                name = item.name
                input_type = item.input_type.lower()
                if (not name or len(name) > 128 or any(ord(char) < 0x20 or ord(char) == 0x7f for char in name)
                        or item.location != 'body' or name.lower() == 'answer' or 'challenge' in name.lower()):
                    continue
                if re.search(r'(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential|email)', name):
                    if input_type == 'hidden' and re.search(r'(?i)(csrf|_token$)', name):
                        base_pairs.append((name, item.default_value))
                    elif input_type == 'password':
                        base_pairs.append((name, ''))
                    elif input_type == 'email':
                        base_pairs.append((name, 'swarm@example.invalid'))
                    continue
                if input_type == 'file':
                    continue
                if input_type in {'radio', 'checkbox'} and not item.selected:
                    continue
                if input_type in {'hidden', 'select', 'submit', 'radio', 'checkbox'}:
                    value = item.default_value
                    if input_type == 'submit' and not value:
                        value = 'submit'
                    base_pairs.append((name, value))
                elif input_type in {'text', 'search', 'number', 'textarea'}:
                    base_pairs.append((name, ''))
                    testable.append(item)
            for item in testable:
                input_key = ('POST', form_url, item.name)
                if input_key in seen_detection_inputs:
                    continue
                seen_detection_inputs.add(input_key)
                original = '1' if item.input_type == 'number' or item.name.lower() == 'id' or item.name.lower().endswith('_id') else 'swarmprobe'
                pairs = [(name, original if name == item.name else value) for name, value in base_pairs]
                value_priority = 0 if original.isdigit() else 1
                detection_inputs.append((parameter_priority(item.name), value_priority, 'POST', form_url, None, item.name, original, tuple(pairs)))
        detection_inputs.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[5]))
        detection_total = len(detection_inputs)
        total_get = sum(1 for item in detection_inputs if item[2] == 'GET')
        total_post = detection_total - total_get
        event_queue.put({"type": "worker_stage", "worker": "detection", "state": "running", "total_inputs": detection_total})
        def detection_worker() -> None:
            processed = 0
            checked = 0
            checked_get = 0
            checked_post = 0
            skipped_unsupported = 0
            skipped_budget = 0
            failed = 0
            def report_progress() -> None:
                event_queue.put({"type": "detection_progress", "done": processed, "total": detection_total})
            def publish_candidate(finding) -> None:
                detection_findings.append(finding)
                event_queue.put({
                    "type": "detection_candidate", "vulnerability_type": finding.vulnerability_type,
                    "title": finding.title[:200], "severity": finding.severity,
                    "confidence": finding.confidence, "endpoint": finding.endpoint[:2048],
                    "parameter": finding.parameter[:128], "summary": finding.summary[:2000],
                    "evidence_json": finding.evidence_json[:4096],
                })
            for index, (_priority, _value_priority, method, url, baseline, parameter, value, form_pairs) in enumerate(detection_inputs):
                if (not value or len(value) > 128 or not value.isascii()
                        or re.search(r'(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential|email)', parameter)):
                    skipped_unsupported += 1
                    processed += 1
                    report_progress()
                    continue
                request_cost = 17 if method == 'POST' else 8
                if checked >= max_detection_parameters or detection_limits['requests'] + request_cost > max_detection_requests:
                    skipped_budget = detection_total - index
                    processed = detection_total
                    report_progress()
                    break
                checked += 1
                if method == 'GET':
                    checked_get += 1
                else:
                    checked_post += 1
                detection_limits['parameters'] = checked
                detection_limits['requests'] += request_cost
                event_queue.put({"type": "detection_started", "method": method, "parameter": parameter})
                def report_probe(probe_method, name, payload, condition, repetition, status):
                    technique = "error" if condition.startswith("error_") else "boolean"
                    event_queue.put({"type": "detection_probe", "technique": technique,
                                     "repetition": repetition, "status": status})
                    report_payload(probe_method, name, payload, condition, repetition, status)
                try:
                    if method == 'GET':
                        error_finding = _active_get_error_finding(target, url, parameter, baseline, settings, cookie_header, payload_callback=report_probe)
                        boolean_finding = _active_get_boolean_finding(target, url, parameter, baseline, settings, cookie_header, payload_callback=report_payload)
                        findings = tuple(item for item in (error_finding, boolean_finding) if item is not None)
                    else:
                        findings = _active_post_findings(target, url, parameter, form_pairs, value, settings, cookie_header, payload_callback=report_payload)
                except Exception:
                    failed += 1
                    processed += 1
                    event_queue.put({"type": "detection_failed", "error_type": "DetectionError"})
                    report_progress()
                    continue
                for finding in findings:
                    publish_candidate(finding)
                if not findings:
                    event_queue.put({"type": "detection_finished", "parameter": parameter, "result": "no_signal"})
                processed += 1
                report_progress()
            event_queue.put({
                "type": "detection_summary", "total": detection_total, "checked": checked,
                "checked_get": checked_get, "checked_post": checked_post,
                "total_get": total_get, "total_post": total_post,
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



def _safe_post_form_context(parameters, selected_parameter: str):
    """Build a synthetic POST body from a freshly parsed form, never user values."""
    from urllib.parse import urlsplit

    pairs: list[tuple[str, str]] = []
    selected_type = ""
    for item in parameters:
        name = item.name
        input_type = item.input_type.lower()
        lowered = name.lower()
        if (not name or len(name) > 128 or item.location != "body"
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in name)
                or lowered == "answer" or "challenge" in lowered or input_type == "file"):
            continue
        if re.search(r"(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential|email)", name):
            if input_type == "hidden" and re.search(r"(?i)(csrf|_token$)", name):
                pairs.append((name, item.default_value))
            elif input_type == "password":
                pairs.append((name, ""))
            elif input_type == "email":
                pairs.append((name, "swarm@example.invalid"))
            continue
        if input_type in {"radio", "checkbox"} and not item.selected:
            continue
        if input_type in {"hidden", "select", "submit", "radio", "checkbox"}:
            value = item.default_value or ("submit" if input_type == "submit" else "")
            pairs.append((name, value))
        elif input_type in {"text", "search", "number", "textarea"}:
            pairs.append((name, ""))
            if name == selected_parameter:
                selected_type = input_type
    if not selected_type:
        return (), ""
    original = "1" if selected_type == "number" or selected_parameter.lower() == "id" or selected_parameter.lower().endswith("_id") else "swarmprobe"
    selected = False
    for index, (name, _value) in enumerate(pairs):
        if name == selected_parameter and not selected:
            pairs[index] = (name, original)
            selected = True
    return (tuple(pairs), original) if selected else ((), "")


def sqli_assessment_process_entry(
    event_queue: Any, settings_data: dict[str, Any], target_url: str,
    max_pages: int = 1, credential_receiver: Any = None,
    start_url: str | None = None, parameter: str = "", method: str = "GET",
) -> None:
    """Run the independent SQLi engine against one observed GET or POST input."""
    cookie_header = ""
    try:
        if credential_receiver is not None:
            try:
                cookie_header = credential_receiver.recv()
            finally:
                credential_receiver.close()
        method = method.upper() if isinstance(method, str) else ""
        if not start_url or not parameter or method not in {"GET", "POST"}:
            raise ValueError("Missing or unsupported selected SQLi request context.")
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)
        from swarm.engines.scanner.engine import (
            _active_post_findings, fetch_scanner_observation,
        )
        from swarm.engines.sql.signals import analyze_sql_error_signals
        from swarm.engines.sql.dbms import fingerprint_from_signals

        baseline = fetch_scanner_observation(target, start_url, settings, cookie_header)
        fingerprint = fingerprint_from_signals(
            analyze_sql_error_signals(baseline.body.decode("utf-8", errors="replace")).signals
        )
        event_queue.put({"type": "sqli_dbms", "name": fingerprint.display_name,
                         "confidence": fingerprint.confidence})

        def report(probe_method: str, name: str, payload: str, condition: str,
                   repetition: int, status: int) -> None:
            technique = "error" if condition.startswith("error_") else "boolean"
            event_queue.put({"type": "sqli_probe", "technique": technique,
                             "repetition": repetition, "status": status})

        if method == "GET":
            from swarm.engines.sql.engine import assess_get_parameter

            def request(url: str):
                return fetch_scanner_observation(target, url, settings, cookie_header)

            result = assess_get_parameter(
                start_url, parameter, baseline, request,
                dbms=fingerprint.key, payload_callback=lambda technique, payload, repetition, status:
                    event_queue.put({"type": "sqli_probe", "technique": technique,
                                     "repetition": repetition, "status": status}),
            )
            findings = result.findings
            result_fingerprint = result.fingerprint
            result_confidence = result.fingerprint_confidence
        else:
            from swarm.engines.discovery import parse_html_document
            page = baseline.body.decode("utf-8", errors="replace")
            discovery = parse_html_document(page, start_url)
            start_path = urlsplit(start_url).path
            matching_form = next((
                form for form in discovery.forms
                if form.method == "POST"
                and urlsplit(form.url).path == start_path
                and any(item.name == parameter for item in form.parameters)
            ), None)
            if matching_form is None:
                raise ValueError("The authorized page no longer exposes the selected POST form field.")
            form_pairs, original = _safe_post_form_context(matching_form.parameters, parameter)
            if not form_pairs or not original:
                raise ValueError("The selected POST field has no supported safe synthetic form context.")
            findings = _active_post_findings(
                target, matching_form.url, parameter, form_pairs, original,
                settings, cookie_header, payload_callback=report,
            )
            result_fingerprint = fingerprint.display_name
            result_confidence = fingerprint.confidence

        event_queue.put({"type": "sqli_dbms",
                         "name": result_fingerprint if result_fingerprint != "Not identified" else fingerprint.display_name,
                         "confidence": result_confidence if result_confidence != "unknown" else fingerprint.confidence})
        event_queue.put({
            "type": "completed", "target_url": target.target_url, "skipped_out_of_scope": 0,
            "observations": [{"url": baseline.url, "status_code": baseline.status_code,
                "duration_ms": baseline.duration_ms, "response_bytes": baseline.response_bytes,
                "body_sha256": baseline.body_sha256}],
            "get_parameters": [], "post_parameters": [],
            "findings": [{"vulnerability_type": item.vulnerability_type, "title": item.title,
                "severity": item.severity, "confidence": item.confidence, "endpoint": item.endpoint,
                "parameter": item.parameter, "summary": item.summary, "evidence_json": item.evidence_json}
                for item in findings],
        })
    except Exception as exc:
        event_queue.put({"type": "error", "error_type": type(exc).__name__,
                         "reason": str(exc)[:240] if isinstance(exc, ValueError) else ""})
    finally:
        cookie_header = ""
