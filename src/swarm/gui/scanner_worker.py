"""Spawned worker for the general website scanner.

The worker performs network I/O only. It never opens or writes the database.
Only bounded, body-free metadata crosses the process boundary.
"""
from __future__ import annotations

from typing import Any
from threading import Thread
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import json
import re
import time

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
    """Run Worker 1 to completion, then run Worker 2 against its inventory.

    Worker 1 publishes discovered inputs into a bounded in-memory queue, but
    Worker 2 is not started until the complete crawl and inventory have ended.
    This enforces the operator workflow: discovery first, vulnerability checks second.
    """
    import queue

    cookie_header = ""
    stage = "worker_initialization"
    detector = None
    detection_queue = queue.Queue(maxsize=10001)
    stop_detection = object()
    detection_findings: list[Any] = []
    detection_limits = {"parameters": 0, "requests": 0}
    stats = {
        "total": 0, "processed": 0, "checked": 0, "checked_get": 0,
        "checked_post": 0, "skipped_unsupported": 0, "skipped_budget": 0,
        "failed": 0, "total_get": 0, "total_post": 0,
        "post_deferred": 0, "timed_out": 0,
    }
    seen_inputs: set[tuple[str, str, str]] = set()
    max_detection_inputs = 10000
    max_detection_parameters = 75
    max_detection_requests = 3600

    try:
        if credential_receiver is not None:
            try:
                cookie_header = credential_receiver.recv()
            finally:
                credential_receiver.close()
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)

        from swarm.engines.scanner.engine import (
            _active_post_findings, fetch_scanner_observation,
        )
        from swarm.engines.sql.engine import assess_get_parameter

        def report_request_started(url: str) -> None:
            event_queue.put({"type": "request_started", "url": url[:2048]})

        def report_candidate(method: str, url: str, parameters: tuple[str, ...]) -> None:
            event_queue.put({
                "type": "candidate", "method": method[:10], "url": url[:2048],
                "parameters": [name[:256] for name in parameters[:256]],
            })

        def report_payload(method: str, parameter: str, payload: str, condition: str,
                           repetition: int, status_code: int) -> None:
            # Preserve the exact submitted payload in activity events. These
            # events are transient UI telemetry and are not persisted as finding evidence.
            if condition in {"true", "false"}:
                event_queue.put({
                    "type": "sqli_payload_evidence",
                    "method": method, "parameter": parameter,
                    "payload": payload[:256], "condition": condition,
                    "repetition": repetition, "status": status_code,
                })

        def report_progress(done: int, maximum: int, url: str, status: int) -> None:
            event_queue.put({
                "type": "progress", "done": done, "maximum": maximum,
                "url": url[:2048], "status": status,
            })

        def parameter_priority(name: str) -> int:
            normalized = name.lower()
            if normalized == "id" or normalized.endswith("_id") or normalized in {
                "item", "product", "user", "username", "category", "isbn", "bookisbn",
            }:
                return 0
            if normalized in {"q", "query", "search", "term", "lookup", "page", "keyword"}:
                return 1
            return 2

        def enqueue_detection(item: tuple) -> None:
            if stats["total"] >= max_detection_inputs:
                event_queue.put({"type": "detection_skipped", "reason": "discovery_input_limit"})
                return
            stats["total"] += 1
            if item[2] == "GET":
                stats["total_get"] += 1
            else:
                stats["total_post"] += 1
            # Bounded backpressure prevents unbounded memory growth while
            # guaranteeing discovered inputs are not silently dropped.
            detection_queue.put(item)

        def publish_detection(url, baseline, pairs) -> None:
            normalized_pairs = tuple((str(name), str(value)) for name, value in pairs[:256])
            for name, value in normalized_pairs:
                key = ("GET", url, name)
                if key in seen_inputs:
                    continue
                seen_inputs.add(key)
                # Empty query values are still real discovered inputs (for
                # example, bookPerPub.php?pubid=). Preserve the parameter and
                # seed a deterministic, non-sensitive value for active checks.
                # The original URL remains the crawl evidence; only the Worker 2
                # candidate URL receives this synthetic value.
                candidate_value = value if value else (
                    "1" if name.lower() == "id" or name.lower().endswith("_id")
                    or name.lower() in {"pubid", "bookid", "userid", "productid"}
                    else "swarmprobe"
                )
                if not value:
                    parts = urlsplit(url)
                    query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
                    replaced = False
                    updated = []
                    for query_name, query_value in query:
                        if query_name == name and not replaced:
                            updated.append((query_name, candidate_value))
                            replaced = True
                        else:
                            updated.append((query_name, query_value))
                    if not replaced:
                        updated.append((name, candidate_value))
                    url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(updated), ""))
                priority = parameter_priority(name)
                value_priority = 0 if candidate_value.isdigit() else 1
                enqueue_detection((priority, value_priority, "GET", url, baseline, name, candidate_value, (), None))

        def publish_post_detection(url, page_observation, parameters) -> None:
            # Worker 1 inventories form fields without submitting them. After
            # the crawl completes, Worker 2 tests only safe synthetic fields.
            for field in tuple(parameters)[:256]:
                name = getattr(field, "name", "")
                if not isinstance(name, str) or not name:
                    continue
                key = ("POST", url, name)
                if key in seen_inputs:
                    continue
                seen_inputs.add(key)
                form_pairs, original = _safe_post_form_context(tuple(parameters), name)
                if not form_pairs or not original:
                    # Sensitive/unsupported controls are intentionally excluded,
                    # not deferred work. Keep them out of the active-check count.
                    stats["skipped_unsupported"] += 1
                    continue
                priority = parameter_priority(name)
                value_priority = 0 if original.isdigit() else 1
                enqueue_detection((
                    priority, value_priority, "POST", url, page_observation,
                    name, original, form_pairs, url,
                ))

        def detection_worker() -> None:
            deadline = time.monotonic() + 300.0
            detection_settings = settings.model_copy(update={
                "http_timeout_seconds": min(settings.http_timeout_seconds, 5.0)
            })
            request_sequence = [0]
            while True:
                item = detection_queue.get()
                if item is stop_detection:
                    break
                if time.monotonic() >= deadline:
                    stats["timed_out"] = 1
                    event_queue.put({"type": "detection_timeout", "limit_seconds": 300})
                    break
                _priority, _value_priority, method, url, baseline, parameter, value, form_pairs, form_page_url = item
                if (
                    not value or len(value) > 128 or not value.isascii()
                    or re.search(
                        r"(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential|email)",
                        parameter,
                    )
                ):
                    stats["skipped_unsupported"] += 1
                    stats["processed"] += 1
                    event_queue.put({
                        "type": "detection_progress", "done": stats["processed"],
                        "total": max(stats["total"], stats["processed"]),
                    })
                    continue

                request_cost = 48
                if (
                    stats["checked"] >= max_detection_parameters
                    or detection_limits["requests"] + request_cost > max_detection_requests
                ):
                    stats["skipped_budget"] += 1
                    stats["processed"] += 1
                    event_queue.put({
                        "type": "detection_progress", "done": stats["processed"],
                        "total": max(stats["total"], stats["processed"]),
                    })
                    continue

                stats["checked"] += 1
                stats["checked_post" if method == "POST" else "checked_get"] += 1
                detection_limits["parameters"] = stats["checked"]
                detection_limits["requests"] += request_cost
                event_queue.put({
                    "type": "detection_started", "method": method,
                    "parameter": parameter,
                })

                last_request_id = [0]

                def report_probe(probe_method, name, payload, condition, repetition, status):
                    technique = condition.removesuffix("_probe")
                    if technique.startswith("error_"):
                        technique = "error"
                    event_queue.put({
                        "type": "detection_probe", "technique": technique,
                        "repetition": repetition, "status": status,
                        "request_id": last_request_id[0],
                    })
                    event_queue.put({
                        "type": "sqli_payload_evidence", "method": probe_method,
                        "parameter": name, "payload": payload[:256],
                        "condition": technique, "repetition": repetition, "status": status,
                        "request_id": last_request_id[0],
                    })

                def report_sqli_probe(probe: dict) -> None:
                    if not isinstance(probe, dict):
                        return
                    event = {
                        "type": "detection_probe",
                        "technique": probe.get("technique"),
                        "repetition": probe.get("repetition"),
                        "status": probe.get("status"),
                        "duration_ms": probe.get("duration_ms"),
                        "response_bytes": probe.get("response_bytes"),
                        "outcome": probe.get("outcome"),
                        "failure_reason": probe.get("failure_reason", ""),
                        "request_id": last_request_id[0],
                    }
                    if isinstance(probe.get("oracle_class"), str) and probe["oracle_class"] in {
                        "TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS",
                    }:
                        event["oracle_class"] = probe["oracle_class"]
                    event_queue.put(event)

                try:
                    if method == "GET":
                        def request(candidate_url: str):
                            if time.monotonic() >= deadline:
                                raise TimeoutError("Worker 2 time limit reached.")
                            request_sequence[0] += 1
                            last_request_id[0] = request_sequence[0]
                            event_queue.put({
                                "type": "request_started",
                                "request_id": last_request_id[0],
                                "url": candidate_url[:2048],
                            })
                            observation = fetch_scanner_observation(
                                target, candidate_url, detection_settings, cookie_header
                            )
                            event_queue.put({
                                "type": "request_completed",
                                "request_id": last_request_id[0],
                                "url": candidate_url[:2048],
                                "status": observation.status_code,
                            })
                            return observation

                        def report_get_probe(technique, payload, repetition, status):
                            event_queue.put({
                                "type": "sqli_payload_evidence", "method": "GET",
                                "parameter": parameter, "payload": payload[:256],
                                "condition": technique, "repetition": repetition,
                                "status": status, "request_id": last_request_id[0],
                            })

                        assessment = assess_get_parameter(
                            url, parameter, baseline, request, dbms=None,
                            payload_callback=report_get_probe,
                            probe_callback=report_sqli_probe,
                        )
                        findings = assessment.findings
                        event_queue.put({
                            "type": "sqli_dbms",
                            "name": assessment.fingerprint,
                            "confidence": assessment.fingerprint_confidence,
                        })
                        if "request_filter_interference" in assessment.techniques_run:
                            event_queue.put({
                                "type": "assessment_notice",
                                "message": "HTTP filtering/rate limiting interfered with one or more probes; a negative result is inconclusive.",
                            })
                    else:
                        findings = _active_post_findings(
                            target, url, parameter, form_pairs, value, detection_settings,
                            cookie_header, payload_callback=report_probe,
                            form_page_url=form_page_url, deadline_monotonic=deadline,
                        )
                except TimeoutError:
                    stats["timed_out"] = 1
                    event_queue.put({"type": "detection_timeout", "limit_seconds": 300})
                    break
                except Exception:
                    stats["failed"] += 1
                    findings = ()
                    event_queue.put({"type": "detection_failed", "error_type": "DetectionError"})

                for finding in findings:
                    detection_findings.append(finding)
                    event_queue.put({
                        "type": "detection_candidate",
                        "vulnerability_type": finding.vulnerability_type,
                        "title": finding.title[:200], "severity": finding.severity,
                        "confidence": finding.confidence, "endpoint": finding.endpoint[:2048],
                        "parameter": finding.parameter[:128], "summary": finding.summary[:2000],
                        "evidence_json": finding.evidence_json[:4096],
                    })
                if not findings:
                    event_queue.put({
                        "type": "detection_finished", "parameter": parameter,
                        "result": "no_signal",
                    })
                stats["processed"] += 1
                event_queue.put({
                    "type": "detection_progress", "done": stats["processed"],
                    "total": max(stats["total"], stats["processed"]),
                })

            event_queue.put({
                "type": "detection_summary",
                "total": stats["total"], "checked": stats["checked"],
                "checked_get": stats["checked_get"], "checked_post": stats["checked_post"],
                "total_get": stats["total_get"], "total_post": stats["total_post"],
                "post_deferred": stats["post_deferred"],
                "skipped_unsupported": stats["skipped_unsupported"],
                "skipped_budget": stats["skipped_budget"], "failed": stats["failed"],
                "timed_out": stats["timed_out"],
                "request_budget": max_detection_requests,
            })

        event_queue.put({"type": "worker_stage", "worker": "discovery", "state": "running"})
        event_queue.put({"type": "worker_stage", "worker": "detection", "state": "waiting"})

        stage = "worker_1_discovery"
        result = run_website_scan(
            settings, target, max_pages=max_pages,
            progress_callback=report_progress,
            request_callback=report_request_started,
            candidate_callback=report_candidate,
            cookie_header=cookie_header, start_url=start_url,
            payload_callback=report_payload,
            detection_callback=publish_detection,
            post_detection_callback=publish_post_detection,
        )
        # Worker 1 is completely finished: only now may Worker 2 begin network checks.
        event_queue.put({
            "type": "worker_stage", "worker": "discovery", "state": "completed",
            "pages": len(result.observations), "get_inputs": stats["total_get"],
            "post_inputs": stats["total_post"],
        })
        pending = []
        while True:
            try:
                pending.append(detection_queue.get_nowait())
            except queue.Empty:
                break
        pending.sort(key=lambda item: (item[0], item[1]))
        for item in pending:
            detection_queue.put(item)
        event_queue.put({
            "type": "worker_stage", "worker": "detection", "state": "running",
            "total_inputs": len(pending),
        })
        detector = Thread(target=detection_worker, name="swarm-worker-2-detection", daemon=True)
        detector.start()
        detection_queue.put(stop_detection)
        detector.join(timeout=310)
        if detector.is_alive():
            raise TimeoutError("Worker 2 did not stop within its hard execution deadline.")
        event_queue.put({
            "type": "worker_stage", "worker": "detection",
            "state": "timed_out" if stats["timed_out"] else "completed",
        })

        result = result.__class__(
            target_url=result.target_url, observations=result.observations,
            findings=tuple((*result.findings, *detection_findings)),
            discovered_urls=result.discovered_urls,
            skipped_out_of_scope=result.skipped_out_of_scope,
            get_parameters=result.get_parameters, post_parameters=result.post_parameters,
        )

        stage = "serialize_scan_result"
        event_queue.put({
            "type": "completed",
            "target_url": result.target_url,
            "skipped_out_of_scope": result.skipped_out_of_scope,
            "observations": [
                {
                    "url": item.url, "status_code": item.status_code,
                    "duration_ms": item.duration_ms, "response_bytes": item.response_bytes,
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
                    "vulnerability_type": item.vulnerability_type, "title": item.title,
                    "severity": item.severity, "confidence": item.confidence,
                    "endpoint": item.endpoint, "parameter": item.parameter,
                    "summary": item.summary, "evidence_json": item.evidence_json,
                }
                for item in result.findings
            ],
        })
    except Exception as exc:
        if detector is not None and detector.is_alive():
            try:
                detection_queue.put(stop_detection, timeout=2)
                detector.join(timeout=10)
            except Exception:
                pass
        reason = str(exc)[:240] if isinstance(exc, ValueError) else ""
        event_queue.put({
            "type": "error", "error_type": type(exc).__name__,
            "stage": stage, "reason": reason,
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


def _safe_probe_event(event: Any) -> dict[str, Any] | None:
    """Validate bounded, body-free probe metadata before crossing IPC."""
    if not isinstance(event, dict):
        return None
    technique = event.get("technique")
    repetition = event.get("repetition")
    status = event.get("status")
    duration_ms = event.get("duration_ms")
    response_bytes = event.get("response_bytes")
    outcome = event.get("outcome")
    failure_reason = event.get("failure_reason", "")
    oracle_class = event.get("oracle_class")
    phase = event.get("phase", "probe")
    if (
        oracle_class is not None and oracle_class not in {
            "TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS",
        }
    ) or not isinstance(phase, str) or not re.fullmatch(
        r"(?:probe|oracle_revalidation|scalar_extraction|result_verification)", phase
    ):
        return None
    if (
        not isinstance(technique, str) or not re.fullmatch(r"[a-z0-9_]{1,32}", technique)
        or isinstance(repetition, bool) or not isinstance(repetition, int) or not 0 <= repetition <= 10000
        or isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599
        or isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or not 0 <= duration_ms <= 120000
        or isinstance(response_bytes, bool) or not isinstance(response_bytes, int)
        or not 0 <= response_bytes <= 20 * 1024 * 1024
        or not isinstance(outcome, str) or not re.fullmatch(r"[a-z0-9_]{1,48}", outcome)
        or not isinstance(failure_reason, str) or len(failure_reason) > 240
        or any(ord(char) < 0x20 or ord(char) == 0x7f for char in failure_reason)
    ):
        return None
    return {
        "type": "sqli_probe",
        "technique": technique,
        "repetition": repetition,
        "status": status,
        "duration_ms": duration_ms,
        "response_bytes": response_bytes,
        "outcome": outcome,
        "failure_reason": failure_reason,
        "phase": phase,
        **({"oracle_class": oracle_class} if oracle_class is not None else {}),
    }


def sqli_assessment_process_entry(
    event_queue: Any, settings_data: dict[str, Any], target_url: str,
    max_pages: int = 1, credential_receiver: Any = None,
    start_url: str | None = None, parameter: str = "", method: str = "GET",
    post_url: str | None = None,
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
        if method == "POST":
            raise ValueError(
                "POST SQLi assessment is temporarily deferred while the GET engine is being stabilized. "
                "POST inputs remain inventoried, but no POST payloads are sent in this build."
            )
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)
        from swarm.engines.scanner.engine import (
            _active_post_findings, fetch_scanner_observation,
        )
        from swarm.engines.sql.signals import analyze_sql_error_signals
        from swarm.engines.sql.dbms import fingerprint_from_signals

        event_queue.put({
            "type": "sqli_stage",
            "message": f"SQLI · Starting baseline request for GET parameter '{parameter}'.",
        })
        request_sequence = [0]

        def begin_request(request_url: str) -> int:
            request_sequence[0] += 1
            request_id = request_sequence[0]
            event_queue.put({
                "type": "request_started", "request_id": request_id,
                "url": request_url[:2048],
            })
            return request_id

        baseline_request_id = begin_request(start_url)
        baseline = fetch_scanner_observation(target, start_url, settings, cookie_header)
        event_queue.put({
            "type": "request_completed", "request_id": baseline_request_id,
            "url": start_url[:2048], "status": baseline.status_code,
        })
        event_queue.put({
            "type": "sqli_stage",
            "message": f"SQLI · Baseline received · HTTP {baseline.status_code} · {baseline.response_bytes} bytes.",
        })
        fingerprint = fingerprint_from_signals(
            analyze_sql_error_signals(baseline.body.decode("utf-8", errors="replace")).signals
        )
        # Baseline error signatures are only preliminary evidence. Do not
        # display an "unknown" result here; the completed assessment may
        # identify the DBMS through a verified Boolean dialect expression.
        if fingerprint.key is not None:
            event_queue.put({"type": "sqli_dbms", "name": fingerprint.display_name,
                             "confidence": fingerprint.confidence})

        def report(probe_method: str, name: str, payload: str, condition: str,
                   repetition: int, status: int) -> None:
            technique = condition.removesuffix("_probe")
            event_queue.put({
                "type": "sqli_payload_evidence", "method": method,
                "parameter": name, "payload": payload[:256],
                "condition": technique, "repetition": repetition, "status": status,
                "request_id": last_request_id[0],
            })

        last_request_id = [baseline_request_id]

        def report_probe(event: dict) -> None:
            safe = _safe_probe_event(event)
            if safe is not None:
                safe["request_id"] = last_request_id[0]
                event_queue.put(safe)

        if method == "GET":
            from swarm.engines.sql.engine import assess_get_parameter

            def request(url: str):
                last_request_id[0] = begin_request(url)
                observation = fetch_scanner_observation(target, url, settings, cookie_header)
                event_queue.put({
                    "type": "request_completed", "request_id": last_request_id[0],
                    "url": url[:2048], "status": observation.status_code,
                })
                return observation

            result = assess_get_parameter(
                start_url, parameter, baseline, request,
                dbms=fingerprint.key,
                payload_callback=lambda technique, payload, repetition, status:
                    report("GET", parameter, payload, technique, repetition, status),
                probe_callback=report_probe,
            )
            findings = result.findings
            result_fingerprint = getattr(result, "fingerprint", "Not identified")
            result_confidence = getattr(result, "fingerprint_confidence", "unknown")
            if "request_filter_interference" in result.techniques_run:
                event_queue.put({
                    "type": "assessment_notice",
                    "message": "HTTP filtering/rate limiting interfered with one or more probes; a negative result is inconclusive.",
                })
            raw_report = getattr(result, "report", None)
            report_data = raw_report if isinstance(raw_report, dict) else {}
            for technique_name, technique_data in report_data.get("techniques", {}).items():
                if not isinstance(technique_data, dict):
                    continue
                event_queue.put({
                    "type": "sqli_technique_result",
                    "technique": technique_name,
                    "status": technique_data.get("status", "negative"),
                    "requests": technique_data.get("requests", 0),
                    "failure_reason": str(technique_data.get("failure_reason", ""))[:240],
                })
        else:
            from swarm.engines.discovery import parse_html_document
            page = baseline.body.decode("utf-8", errors="replace")
            discovery = parse_html_document(page, start_url)
            action_url = post_url or start_url
            action_parts = urlsplit(action_url)
            matching_form = next((
                form for form in discovery.forms
                if form.method == "POST"
                and urlsplit(form.url).netloc.lower() == action_parts.netloc.lower()
                and urlsplit(form.url).path == action_parts.path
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
                form_page_url=start_url,
            )
            result_fingerprint = fingerprint.display_name
            result_confidence = fingerprint.confidence
            report_data = {}

        event_queue.put({"type": "sqli_dbms",
                         "name": result_fingerprint if result_fingerprint != "Not identified" else fingerprint.display_name,
                         "confidence": result_confidence if result_confidence != "unknown" else fingerprint.confidence})
        event_queue.put({
            "type": "completed", "target_url": target.target_url, "skipped_out_of_scope": 0,
            "sqli_report": report_data if isinstance(report_data, dict) else {},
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
        # Preserve actionable transport/runtime diagnostics while redacting
        # query-string values and any supplied session cookie.
        reason = str(exc)
        if cookie_header:
            reason = reason.replace(cookie_header, "[redacted-cookie]")
        reason = re.sub(r"([?&][^=&\s]+)=([^&\s]*)", r"\1=[redacted]", reason)
        event_queue.put({
            "type": "error", "error_type": type(exc).__name__,
            "stage": "sqli_assessment",
            "reason": reason[:240] or "Assessment worker failed before producing a result.",
        })
    finally:
        cookie_header = ""

def sqli_metadata_process_entry(
    event_queue: Any, settings_data: dict[str, Any], target_url: str,
    endpoint_url: str, parameter: str, operation: str,
    database_name: str = "", table_name: str = "",
    selected_columns: tuple[str, ...] = (), credential_receiver: Any = None,
    union_columns: int | None = None,
    union_quote_style: str | None = None,
    boolean_true_suffix: str | None = None,
    boolean_false_suffix: str | None = None,
    boolean_dbms: str | None = None,
    error_dbms: str | None = None,
    schema_name: str = "",
    extraction_session: dict[str, Any] | None = None,
    expected_target_id: str | None = None,
    expected_finding_id: str | None = None,
) -> None:
    """Run explicitly requested, bounded DBMS metadata enumeration."""
    cookie_header = ""
    try:
        if credential_receiver is not None:
            try:
                cookie_header = credential_receiver.recv()
            finally:
                credential_receiver.close()
        settings = Settings(**settings_data)
        target = ScannerTarget.from_url(target_url)
        from swarm.engines.scanner.engine import fetch_scanner_observation
        from swarm.engines.sql.engine import MAX_UNION_COLUMNS, enumerate_mysql_metadata

        if extraction_session is not None:
            from swarm.engines.sql.extraction_context import ExtractionSession, endpoint_identity
            stored_session = ExtractionSession.from_dict(extraction_session)
            if (
                not isinstance(expected_target_id, str) or not expected_target_id
                or not isinstance(expected_finding_id, str) or not expected_finding_id
                or stored_session.target_id != expected_target_id
                or stored_session.finding_id != expected_finding_id
                or endpoint_identity(stored_session.target_url) != endpoint_identity(target_url)
                or endpoint_identity(stored_session.endpoint) != endpoint_identity(endpoint_url)
                or stored_session.parameter != parameter
                or stored_session.dbms != boolean_dbms
            ):
                raise ValueError(
                    "Stored SQLi extraction context does not match the worker target, "
                    "finding, endpoint, parameter, or DBMS identity."
                )
            # Use only values from the validated, identity-bound session.
            union_columns = stored_session.union_columns
            union_quote_style = stored_session.union_quote_style
            boolean_true_suffix = stored_session.boolean_true_suffix
            boolean_false_suffix = stored_session.boolean_false_suffix
            error_dbms = stored_session.error_dbms

        union_ready = (
            isinstance(union_columns, int) and not isinstance(union_columns, bool)
            and 1 <= union_columns <= MAX_UNION_COLUMNS
        )
        boolean_ready = (
            isinstance(boolean_true_suffix, str) and isinstance(boolean_false_suffix, str)
            and 0 < len(boolean_true_suffix) <= 96 and 0 < len(boolean_false_suffix) <= 96
            and boolean_true_suffix.isascii() and boolean_false_suffix.isascii()
            and not any(ord(ch) < 0x20 for ch in boolean_true_suffix + boolean_false_suffix)
        )
        from swarm.engines.sql.dbms import get_extraction_capabilities

        capabilities = get_extraction_capabilities(boolean_dbms)
        error_capabilities = get_extraction_capabilities(error_dbms)
        union_catalog_ready = union_ready and capabilities.union_catalog and capabilities.metadata_adapter is not None
        boolean_current_ready = boolean_ready and capabilities.boolean_current_database
        boolean_catalog_ready = boolean_ready and capabilities.boolean_catalog and capabilities.metadata_adapter is not None
        error_ready = bool(error_dbms) and error_capabilities.error_current_database
        if not union_catalog_ready and not boolean_current_ready and not boolean_catalog_ready and not error_ready:
            raise ValueError(
                "The explorer worker requires a verified channel supported by the selected DBMS adapter."
            )
        catalog_ready = union_catalog_ready or boolean_catalog_ready
        if operation == "schemas" and capabilities.metadata_adapter != "postgresql":
            raise ValueError("Schema-stage navigation is registered only for the PostgreSQL adapter.")
        if operation in {"schemas", "tables", "columns"} and not catalog_ready:
            raise ValueError(
                "The selected DBMS adapter does not provide catalog extraction for this channel."
            )
        if operation == "dump" and not (
            capabilities.dump_adapter is not None
            and (union_catalog_ready or (boolean_ready and capabilities.boolean_dump))
        ):
            raise ValueError("Dump Data requires a registered DBMS adapter with a bounded dump implementation.")

        channel_name = (
            f"UNION ({union_columns} columns)" if union_ready else
            "Boolean-blind" if boolean_ready else
            "MySQL error-based" if error_ready else "unknown"
        )
        event_queue.put({
            "type": "sqli_stage",
            "message": (
                f"EXPLORER · Reusing persisted {boolean_dbms} {channel_name} profile; "
                "initial SQLi technique discovery is skipped."
            ),
        })
        event_queue.put({
            "type": "sqli_stage",
            "message": (
                "EXPLORER · Phase 1/3: fresh baseline and stored-oracle "
                "revalidation. Enumeration probes are reported separately."
            ),
        })
        explorer_started = time.monotonic()
        explorer_requests = 0
        request_breakdown = {
            "baseline": 0,
            "oracle_revalidation": 0,
            "scalar_extraction": 0,
            "result_verification": 0,
            "other_enumeration": 0,
        }
        baseline = fetch_scanner_observation(target, endpoint_url, settings, cookie_header)
        explorer_requests += 1
        request_breakdown["baseline"] += 1
        blocked_statuses = {400, 403, 406, 429, 503}
        if baseline.status_code in blocked_statuses:
            raise ValueError(
                f"Explorer stopped: HTTP {baseline.status_code} on the baseline request; "
                "the endpoint or an upstream security control blocked the request."
            )

        def request(candidate_url: str):
            nonlocal explorer_requests
            explorer_requests += 1
            # Every actual HTTP request is counted immediately. Probe telemetry
            # reclassifies this request after the engine reports its phase.
            request_breakdown["other_enumeration"] += 1
            observation = fetch_scanner_observation(target, candidate_url, settings, cookie_header)
            if observation.status_code in blocked_statuses:
                # Do not let the dialect-probing loop interpret a transport or
                # security-control block as an unsupported SQL expression.
                raise ValueError(
                    f"Explorer stopped immediately after HTTP {observation.status_code}; "
                    "the endpoint rejected the enumeration request before a Boolean result could be classified."
                )
            return observation

        def report_probe(event: dict) -> None:
            safe = _safe_probe_event(event)
            if safe is not None:
                phase = safe["phase"]
                bucket = (
                    phase if phase in {
                        "oracle_revalidation", "scalar_extraction", "result_verification",
                    } else "other_enumeration"
                )
                if bucket != "other_enumeration" and request_breakdown["other_enumeration"]:
                    request_breakdown["other_enumeration"] -= 1
                    request_breakdown[bucket] += 1
                event_queue.put(safe)

        event_queue.put({
            "type": "sqli_stage",
            "message": (
                "EXPLORER · Phase 2/3: extracting requested metadata with the "
                "persisted channel; repeated TRUE/FALSE probes are data predicates, "
                "not technique discovery."
            ),
        })
        if operation == "dump":
            if capabilities.dump_adapter == "mysql":
                from swarm.engines.sql.engine import dump_mysql_table_data
                rows = dump_mysql_table_data(
                    endpoint_url, parameter, request, database_name=database_name,
                    table_name=table_name, columns=selected_columns,
                    union_columns=union_columns, union_quote_style=union_quote_style,
                    boolean_true_suffix=boolean_true_suffix if not union_ready else None,
                    boolean_false_suffix=boolean_false_suffix if not union_ready else None,
                    baseline=baseline, probe_callback=report_probe,
                )
            elif capabilities.dump_adapter == "postgresql":
                from swarm.engines.sql.engine import dump_postgresql_table_data
                rows = dump_postgresql_table_data(
                    endpoint_url, parameter, request, schema_name=schema_name,
                    table_name=table_name, columns=selected_columns,
                    boolean_true_suffix=boolean_true_suffix,
                    boolean_false_suffix=boolean_false_suffix,
                    baseline=baseline, probe_callback=report_probe,
                )
            else:
                raise ValueError("No dump executor is registered for the selected DBMS adapter.")
            event_queue.put({
                "type": "dump_result", "columns": list(selected_columns),
                "rows": [list(row) for row in rows],
            })
        else:
            if operation not in {"databases", "schemas", "tables", "columns"}:
                raise ValueError("Unsupported SQLi explorer operation.")
            if error_ready and not union_catalog_ready and not boolean_catalog_ready:
                if operation != "databases":
                    raise ValueError("The verified DBMS error channel supports current-database identification only.")
                from swarm.engines.sql.engine import enumerate_mysql_error_database
                result = enumerate_mysql_error_database(
                    endpoint_url, parameter, request, baseline=baseline,
                    probe_callback=report_probe,
                )
            elif boolean_current_ready and not boolean_catalog_ready and not union_catalog_ready:
                if operation != "databases":
                    raise ValueError("This DBMS adapter currently supports current-database identification only through Boolean extraction.")
                from swarm.engines.sql.engine import enumerate_boolean_current_database
                result = enumerate_boolean_current_database(
                    endpoint_url, parameter, request, baseline=baseline,
                    boolean_true_suffix=boolean_true_suffix,
                    boolean_false_suffix=boolean_false_suffix,
                    probe_callback=report_probe,
                )
            elif boolean_catalog_ready and capabilities.metadata_adapter == "postgresql":
                from swarm.engines.sql.engine import enumerate_postgresql_metadata
                result = enumerate_postgresql_metadata(
                    endpoint_url, parameter, request,
                    operation=operation, baseline=baseline,
                    boolean_true_suffix=boolean_true_suffix,
                    boolean_false_suffix=boolean_false_suffix,
                    database_name=database_name,
                    schema_name=schema_name,
                    table_name=table_name,
                    probe_callback=report_probe,
                )
            elif union_catalog_ready or boolean_catalog_ready:
                if capabilities.metadata_adapter != "mysql":
                    raise ValueError("No catalog enumerator is registered for the selected DBMS adapter.")
                result = enumerate_mysql_metadata(
                    endpoint_url, parameter, request,
                    union_columns=union_columns, union_quote_style=union_quote_style,
                    database_name=database_name or None,
                    table_name=table_name or None, probe_callback=report_probe,
                    include_schemas=operation == "databases",
                    include_tables=operation == "tables",
                    baseline=baseline,
                    boolean_true_suffix=boolean_true_suffix if not union_ready else None,
                    boolean_false_suffix=boolean_false_suffix if not union_ready else None,
                )
            else:
                raise ValueError("No metadata executor is registered for the selected DBMS adapter.")
            event_queue.put({
                "type": "metadata_result",
                "database_name": result.database_name,
                "schemas": list(result.schemas),
                "tables": list(result.tables),
                "columns": [{"name": name, "type": data_type} for name, data_type in result.columns],
                "evidence": list(result.evidence),
                "extraction_mode": getattr(result, "extraction_mode", "union"),
            })
        result_count = (
            len(result.schemas) if operation in {"databases", "schemas"} else
            len(result.tables) if operation == "tables" else
            len(result.columns) if operation == "columns" else
            len(rows)
        )
        explorer_duration = max(0, int(round((time.monotonic() - explorer_started) * 1000)))
        event_queue.put({
            "type": "sqli_stage",
            "message": (
                f"EXPLORER · Phase 3/3: metadata result validated; "
                f"{explorer_requests} HTTP requests were used: "
                f"baseline={request_breakdown['baseline']}, "
                f"oracle revalidation={request_breakdown['oracle_revalidation']}, "
                f"scalar extraction={request_breakdown['scalar_extraction']}, "
                f"result verification={request_breakdown['result_verification']}, "
                f"other enumeration={request_breakdown['other_enumeration']}."
            ),
        })
        event_queue.put({
            "type": "explorer_completed",
            "operation": operation,
            "result_count": result_count,
            "requests": explorer_requests,
            "request_breakdown": dict(request_breakdown),
            "duration_ms": explorer_duration,
            "message": (
                f"SQLi {operation} enumeration completed · {result_count} "
                f"{'databases' if operation == 'databases' else 'schemas' if operation == 'schemas' else 'tables' if operation == 'tables' else 'columns' if operation == 'columns' else 'rows'} returned"
                f" · {explorer_requests} requests "
                f"(baseline={request_breakdown['baseline']}, "
                f"oracle revalidation={request_breakdown['oracle_revalidation']}, "
                f"scalar extraction={request_breakdown['scalar_extraction']}, "
                f"result verification={request_breakdown['result_verification']}, "
                f"other={request_breakdown['other_enumeration']}) "
                f"· {explorer_duration} ms."
            ),
        })
    except Exception as exc:
        event_queue.put({
            "type": "error", "error_type": type(exc).__name__,
            "stage": "sqli_metadata_enumeration",
            "reason": str(exc)[:240] if isinstance(exc, ValueError) else "",
        })
    finally:
        cookie_header = ""

