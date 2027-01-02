"""Tests for the isolated SQLi assessment worker."""

import pytest

from swarm.config import Settings
from swarm.engines.discovery import ParameterCandidate
from swarm.engines.scanner.engine import ScannerObservation, ScannerResult
from swarm.gui.scanner_worker import _safe_post_form_context


def _response(url, body=b"", *, status=200, headers=()):
    import hashlib
    return ScannerObservation(
        url=url, status_code=status, duration_ms=1, response_bytes=len(body),
        body_sha256=hashlib.sha256(body).hexdigest(), content_type="text/html",
        headers=tuple(headers), body=body,
    )


def test_safe_post_assessment_rebuilds_form_with_synthetic_value_and_csrf_only():
    parameters = (
        ParameterCandidate("csrf_token", "body", "hidden", "csrf-ephemeral"),
        ParameterCandidate("username", "body", "text"),
        ParameterCandidate("answer", "body", "radio", "1", True),
        ParameterCandidate("client_side_control_challenge_php_submit_button", "body", "submit", "Submit", True),
        ParameterCandidate("submit", "body", "submit", "Search", True),
    )

    pairs, original = _safe_post_form_context(parameters, "username")

    assert original == "swarmprobe"
    assert pairs == (
        ("csrf_token", "csrf-ephemeral"),
        ("username", "swarmprobe"),
        ("submit", "Search"),
    )
    assert "answer" not in dict(pairs)
    assert "client_side_control_challenge_php_submit_button" not in dict(pairs)


def test_safe_post_assessment_uses_numeric_synthetic_value_for_id():
    parameters = (
        ParameterCandidate("id", "body", "number"),
        ParameterCandidate("submit", "body", "submit", "Search", True),
    )

    pairs, original = _safe_post_form_context(parameters, "id")

    assert original == "1"
    assert pairs == (("id", "1"), ("submit", "Search"))


def test_safe_post_assessment_refuses_unknown_or_sensitive_fields():
    parameters = (
        ParameterCandidate("password", "body", "password"),
        ParameterCandidate("session_token", "body", "hidden", "secret"),
        ParameterCandidate("file", "body", "file"),
    )

    pairs, original = _safe_post_form_context(parameters, "password")

    assert pairs == ()
    assert original == ""

def test_operator_post_assessment_is_deferred_without_network_requests(monkeypatch):
    import queue
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import sqli_assessment_process_entry

    calls = []
    monkeypatch.setattr(engine, "_fetch", lambda *args, **kwargs: calls.append(args))
    events = queue.Queue()
    sqli_assessment_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/mutillidae/", 1, None,
        "http://127.0.0.1/mutillidae/search.php", "username", "POST",
        "http://127.0.0.1/mutillidae/index.php",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    error = next(item for item in received if item.get("type") == "error")
    assert error["error_type"] == "ValueError"
    assert error["stage"] == "sqli_assessment"
    assert "POST SQLi assessment is temporarily deferred" in error["reason"]
    assert calls == []
    assert not any(item.get("type") == "sqli_payload_evidence" for item in received)



def test_worker_two_queues_safe_post_form_fields_after_worker_one(monkeypatch):
    import queue
    from types import SimpleNamespace
    from swarm.engines.scanner import engine
    from swarm.gui import scanner_worker

    events = queue.Queue()
    baseline = _response("http://127.0.0.1/mutillidae/login.php", b"<html>login</html>")
    result = ScannerResult(
        target_url="http://127.0.0.1/mutillidae/",
        observations=(baseline,), findings=(), discovered_urls=(baseline.url,),
        skipped_out_of_scope=0,
    )
    fields = (
        SimpleNamespace(name="username", input_type="text", location="body",
                        default_value="", selected=True),
        SimpleNamespace(name="password", input_type="password", location="body",
                        default_value="", selected=True),
        SimpleNamespace(name="login", input_type="submit", location="body",
                        default_value="Login", selected=True),
    )
    checked = []

    def fake_scan(settings, target, **kwargs):
        kwargs["post_detection_callback"](
            "http://127.0.0.1/mutillidae/login.php", baseline, fields
        )
        return result

    def fake_post(target, url, parameter, form_pairs, original, settings,
                  cookie_header, **kwargs):
        checked.append((url, parameter, form_pairs, original))
        return ()

    monkeypatch.setattr(scanner_worker, "run_website_scan", fake_scan)
    monkeypatch.setattr(engine, "_active_post_findings", fake_post)
    scanner_worker.scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/mutillidae/", 10,
    )

    assert len(checked) == 1
    assert checked[0][0].endswith("/login.php")
    assert checked[0][1] == "username"
    assert checked[0][3] == "swarmprobe"
    assert ("password", "") in checked[0][2]
    assert ("login", "Login") in checked[0][2]
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    summary = next(item for item in received if item.get("type") == "detection_summary")
    assert summary["checked_post"] == 1
    assert summary["post_deferred"] == 0
    assert summary["skipped_unsupported"] >= 2


def test_worker_two_starts_only_after_worker_one_crawl_completes(monkeypatch):
    import queue
    from swarm.engines.scanner import engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.gui import scanner_worker

    order = []
    observed_dbms_profiles = []
    events = queue.Queue()
    baseline = _response("http://127.0.0.1/mutillidae/index.php?id=1", b"<html></html>")
    result = ScannerResult(
        target_url="http://127.0.0.1/mutillidae/",
        observations=(baseline,), findings=(), discovered_urls=(baseline.url,),
        skipped_out_of_scope=0,
    )

    def fake_scan(settings, target, **kwargs):
        order.append("worker1_started")
        kwargs["detection_callback"](
            baseline.url, baseline, (("id", "1"),)
        )
        order.append("worker1_completed")
        return result

    def fake_assessment(url, parameter, baseline, request, *, dbms=None,
                        payload_callback=None, probe_callback=None):
        order.append("worker2_probe")
        observed_dbms_profiles.append(dbms)
        if payload_callback is not None:
            payload_callback("boolean", "1 OR 1=1", 1, 200)
        if probe_callback is not None:
            probe_callback({
                "phase": "probe", "technique": "boolean", "repetition": 1,
                "status": 200, "duration_ms": 5, "response_bytes": len(baseline.body),
                "outcome": "response_captured", "failure_reason": "",
            })
        from types import SimpleNamespace
        return SimpleNamespace(findings=(), report={})


    import threading

    class TrackingThread:
        """Track the start order while retaining real asynchronous thread semantics."""
        def __init__(self, target, **kwargs):
            self.thread = threading.Thread(target=target, **kwargs)

        def start(self):
            order.append("worker2_started")
            self.thread.start()

        def join(self, timeout=None):
            self.thread.join(timeout)

        def is_alive(self):
            return self.thread.is_alive()

    monkeypatch.setattr(scanner_worker, "run_website_scan", fake_scan)
    monkeypatch.setattr(scanner_worker, "Thread", TrackingThread)
    monkeypatch.setattr(sql_engine, "assess_get_parameter", fake_assessment)

    scanner_worker.scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/mutillidae/", 250,
    )

    assert order.index("worker1_completed") < order.index("worker2_started")
    assert order.index("worker2_started") < order.index("worker2_probe")
    assert observed_dbms_profiles == [None]
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    stages = [
        (item["worker"], item["state"])
        for item in received if item.get("type") == "worker_stage"
    ]
    assert stages.index(("discovery", "completed")) < stages.index(("detection", "running"))
    assert ("detection", "waiting") in stages
    payload_index = next(
        i for i, item in enumerate(received)
        if item.get("type") == "sqli_payload_evidence"
    )
    detection_done = next(
        i for i, item in enumerate(received)
        if item.get("type") == "worker_stage"
        and item.get("worker") == "detection"
        and item.get("state") == "completed"
    )
    assert payload_index < detection_done


def test_sqli_assessment_worker_emits_rich_probe_technique_and_report_events(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import SqlAssessmentResult
    from swarm.gui import scanner_worker

    baseline_url = "http://127.0.0.1/store/book.php?bookisbn=978-1-44937-075-6"
    baseline = _response(baseline_url, b"<html>book</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    report = {
        "method": "GET",
        "endpoint": "http://127.0.0.1/store/book.php",
        "parameter": "bookisbn",
        "context": "unquoted_token",
        "dbms": "mysql",
        "dbms_confidence": "probable",
        "techniques_run": ["boolean", "error", "time", "union", "stacked", "inline", "enumeration"],
        "techniques": {
            "union": {
                "status": "confirmed", "requests": 2,
                "failure_reason": "",
            },
            "stacked": {
                "status": "negative", "requests": 1,
                "failure_reason": "A read-only stacked constant SELECT marker was not returned.",
            },
        },
        "requests": 3,
        "duration_ms": 1234,
        "union": {"column_count": 7, "visible_columns": [1, 2, 3], "quote_style": "single"},
        "enumeration": {"attempted": True, "confirmed": True,
                        "version_banner": "8.0.21", "database_name": "store",
                        "failure_reason": ""},
        "final_status": "confirmed",
        "confidence": 90,
        "severity": "high",
    }

    def fake_assessment(url, parameter, baseline, request, *, dbms=None,
                        payload_callback=None, probe_callback=None):
        assert callable(probe_callback)
        probe_callback({
            "phase": "probe", "technique": "union", "repetition": 7,
            "status": 200, "duration_ms": 321, "response_bytes": 3949,
            "outcome": "response_captured_with_reflection", "failure_reason": "",
            "oracle_class": "TRUE_CLASS",
        })
        probe_callback({
            "phase": "probe", "technique": "union", "repetition": 8,
            "status": 500, "duration_ms": 50, "response_bytes": 81,
            "outcome": "http_error", "failure_reason": "HTTP status 500",
        })
        if payload_callback is not None:
            payload_callback("union", "978-1-44937-075-6' AND 1=2 UNION ALL SELECT 'X'-- ", 7, 200)
        return SqlAssessmentResult(
            (), "mysql", "probable", ("union",), (), report=report,
        )

    monkeypatch.setattr(sql_engine, "assess_get_parameter", fake_assessment)
    events = queue.Queue()
    scanner_worker.sqli_assessment_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/store/", 1, None, baseline_url, "bookisbn", "GET",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    stages = [item for item in received if item.get("type") == "sqli_stage"]
    assert len(stages) >= 2
    assert stages[0]["message"].startswith("SQLI · Starting baseline request")
    assert stages[1]["message"].startswith("SQLI · Baseline received")
    requests = [item for item in received if item.get("type") == "request_started"]
    assert requests[0]["url"] == baseline_url
    assert requests[0]["request_id"] == 1
    assert len(requests) == 1  # mocked assessment does not invoke the request callback
    baseline_completion = next(
        item for item in received if item.get("type") == "request_completed"
    )
    assert baseline_completion["request_id"] == 1
    assert baseline_completion["status"] == 200

    probe_events = [item for item in received if item.get("type") == "sqli_probe"]
    assert len(probe_events) == 2
    assert probe_events[0]["technique"] == "union"
    assert probe_events[0]["request_id"] == 1
    assert probe_events[0]["repetition"] == 7
    assert probe_events[0]["status"] == 200
    assert probe_events[0]["duration_ms"] == 321
    assert probe_events[0]["response_bytes"] == 3949
    assert probe_events[0]["outcome"] == "response_captured_with_reflection"
    assert probe_events[0]["oracle_class"] == "TRUE_CLASS"
    assert probe_events[1]["failure_reason"] == "HTTP status 500"
    assert "oracle_class" not in probe_events[1]
    technique_events = [
        item for item in received if item.get("type") == "sqli_technique_result"
    ]
    assert {(item["technique"], item["status"], item["requests"]) for item in technique_events} == {
        ("union", "confirmed", 2), ("stacked", "negative", 1),
    }
    completion = next(item for item in received if item.get("type") == "completed")
    assert completion["sqli_report"] == report
    payload_event = next(
        item for item in received if item.get("type") == "sqli_payload_evidence"
    )
    assert payload_event["payload"].startswith("978-1-44937-075-6")


def test_sqli_metadata_worker_emits_rich_probes_and_timed_completion(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import MySQLMetadataResult
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/store/book.php?bookisbn=978-1-44937-075-6"
    baseline = _response(endpoint, b"<html>book</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )

    def fake_enumerate(url, parameter, request, *, probe_callback=None,
                       union_columns=None, union_quote_style=None, database_name=None, table_name=None,
                       payload_callback=None, include_schemas=True,
                       include_tables=True, baseline=None, boolean_true_suffix=None,
                       boolean_false_suffix=None):
        assert callable(probe_callback)
        # Model the enumerator's one real HTTP request before reporting its probe.
        request(url)
        probe_callback({
            "phase": "probe", "technique": "enumeration", "repetition": 1,
            "status": 200, "duration_ms": 42, "response_bytes": 1234,
            "outcome": "response_captured_with_reflection", "failure_reason": "",
        })
        return MySQLMetadataResult(
            database_name="", schemas=("information_schema", "store"),
            tables=(), columns=(), evidence=({"source": "information_schema.schemata", "limit": 50},),
        )

    monkeypatch.setattr(sql_engine, "enumerate_mysql_metadata", fake_enumerate)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/store/", endpoint, "bookisbn", "databases",
        union_columns=1, boolean_dbms="mysql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    probe = next(item for item in received if item.get("type") == "sqli_probe")
    assert probe["technique"] == "enumeration"
    assert probe["status"] == 200
    assert probe["duration_ms"] == 42
    assert probe["response_bytes"] == 1234
    metadata = next(item for item in received if item.get("type") == "metadata_result")
    assert metadata["schemas"] == ["information_schema", "store"]
    completed = next(item for item in received if item.get("type") == "explorer_completed")
    assert completed["operation"] == "databases"
    assert completed["result_count"] == 2
    assert completed["requests"] >= 1
    assert completed["duration_ms"] >= 0
    assert completed["request_breakdown"]["baseline"] == 1
    assert completed["request_breakdown"]["other_enumeration"] == 1
    assert sum(completed["request_breakdown"].values()) == completed["requests"]
    assert "baseline=1" in completed["message"] and "ms" in completed["message"]


def test_sqli_metadata_worker_stops_on_http_400_before_oracle_classification(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/item.php?id=1"
    baseline = _response(endpoint, b"<html>record</html>")
    rejected = _response(endpoint, b"<h1>Invalid id</h1>", status=400)
    observations = iter((baseline, rejected))
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: next(observations),
    )

    def trigger_rejected_request(url, parameter, request, **kwargs):
        request(url)
        raise AssertionError("HTTP 400 must stop the worker before extraction continues.")

    monkeypatch.setattr(sql_engine, "enumerate_postgresql_metadata", trigger_rejected_request)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", endpoint, "id", "databases",
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        boolean_dbms="postgresql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    error = next(item for item in received if item.get("type") == "error")
    assert "HTTP 400" in error["reason"]
    assert "before a Boolean result could be classified" in error["reason"]


def test_sqli_metadata_worker_rejects_missing_union_evidence_before_network():
    from swarm.gui.scanner_worker import sqli_metadata_process_entry

    class EventQueue:
        def __init__(self):
            self.events = []

        def put(self, event):
            self.events.append(event)

    events = EventQueue()
    sqli_metadata_process_entry(
        events,
        Settings().model_dump(mode="python"),
        "https://example.test/",
        "https://example.test/item?id=7",
        "id",
        "databases",
    )

    assert events.events[-1]["type"] == "error"
    assert "verified channel supported by the selected DBMS adapter" in events.events[-1]["reason"]


def test_sqli_metadata_worker_accepts_persisted_boolean_evidence(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import MySQLMetadataResult
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/store/book.php?bookisbn=978-1-44937-075-6"
    baseline = _response(endpoint, b"<html>book</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    captured = {}

    def fake_enumerate(url, parameter, request, **kwargs):
        captured.update(kwargs)
        return MySQLMetadataResult(
            database_name="", schemas=("information_schema", "store"),
            tables=(), columns=(), evidence=(), extraction_mode="boolean",
        )

    monkeypatch.setattr(sql_engine, "enumerate_mysql_metadata", fake_enumerate)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/store/", endpoint, "bookisbn", "databases",
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        boolean_dbms="mysql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    assert captured["boolean_true_suffix"] == "' AND '1'='1"
    assert captured["boolean_false_suffix"] == "' AND '1'='2"
    metadata = next(item for item in received if item.get("type") == "metadata_result")
    assert metadata["extraction_mode"] == "boolean"
    assert metadata["schemas"] == ["information_schema", "store"]


def test_sqli_metadata_worker_rejects_boolean_union_count_before_network():
    from swarm.gui.scanner_worker import sqli_metadata_process_entry

    class EventQueue:
        def __init__(self):
            self.events = []

        def put(self, event):
            self.events.append(event)

    events = EventQueue()
    sqli_metadata_process_entry(
        events,
        Settings().model_dump(mode="python"),
        "https://example.test/",
        "https://example.test/item?id=7",
        "id",
        "databases",
        union_columns=True,
    )

    assert events.events[-1]["type"] == "error"
    assert "verified channel supported by the selected DBMS adapter" in events.events[-1]["reason"]



def test_sqli_metadata_worker_uses_generic_boolean_dbms_detection(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import MySQLMetadataResult
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/kingdom/item.php?id=7"
    baseline = _response(endpoint, b"<html>record</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    captured = {}

    def fake_enumerate(url, parameter, request, **kwargs):
        captured.update(kwargs)
        return MySQLMetadataResult(
            database_name="", schemas=("postgres", "kingdom_gourmet"),
            tables=(), columns=(), evidence=({"dbms_profile": "postgresql"},),
            extraction_mode="boolean-postgresql",
        )

    monkeypatch.setattr(sql_engine, "enumerate_postgresql_metadata", fake_enumerate)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/kingdom/", endpoint, "id", "databases",
        boolean_true_suffix=" AND 1=1",
        boolean_false_suffix=" AND 1=2",
        boolean_dbms="postgresql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    metadata = next(item for item in received if item.get("type") == "metadata_result")
    assert metadata["database_name"] == ""
    assert metadata["schemas"] == ["postgres", "kingdom_gourmet"]
    assert metadata["extraction_mode"] == "boolean-postgresql"




@pytest.mark.parametrize(
    ("operation", "database_name", "schema_name", "table_name", "result"),
    [
        ("schemas", "swarm_lab", "", "", ("public", "audit")),
        ("tables", "swarm_lab", "public", "", ("articles", "audit_log")),
        ("columns", "swarm_lab", "public", "articles", (("id", "bigint"),)),
    ],
)
def test_postgresql_catalog_worker_routes_selected_scope(monkeypatch, operation,
        database_name, schema_name, table_name, result):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import SqlMetadataResult
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/item.php?id=1"
    baseline = _response(endpoint, b"<html>record</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    captured = {}

    def fake_enumerate(url, parameter, request, **kwargs):
        captured.update(kwargs)
        return SqlMetadataResult(
            database_name=database_name,
            schemas=result if operation == "schemas" else (),
            tables=result if operation == "tables" else (),
            columns=result if operation == "columns" else (),
            evidence=(), extraction_mode="boolean-postgresql",
        )

    monkeypatch.setattr(sql_engine, "enumerate_postgresql_metadata", fake_enumerate)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", endpoint, "id", operation,
        database_name=database_name, table_name=table_name,
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        boolean_dbms="postgresql", schema_name=schema_name,
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    metadata = next(item for item in received if item.get("type") == "metadata_result")
    assert captured["operation"] == operation
    assert captured["database_name"] == database_name
    assert captured["schema_name"] == schema_name
    assert captured["table_name"] == table_name
    assert metadata["extraction_mode"] == "boolean-postgresql"
    completed = next(item for item in received if item.get("type") == "explorer_completed")
    assert completed["result_count"] == len(result)

def test_sqli_metadata_worker_rejects_non_mysql_union_from_mysql_catalog_path(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/item.php?id=7"
    baseline = _response(endpoint, b"<html>record</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    events = queue.Queue()

    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", endpoint, "id", "tables",
        database_name="store", union_columns=2, boolean_dbms="postgresql",
    )

    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    error = next(item for item in received if item.get("type") == "error")
    assert "verified channel supported by the selected DBMS adapter" in error["reason"]


def test_sqli_assessment_worker_exposes_redacted_runtime_error_reason(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.gui import scanner_worker

    def fail(*_args, **_kwargs):
        raise RuntimeError("transport failed for https://example.test/item?id=7&token=secret")

    monkeypatch.setattr(scanner_engine, "fetch_scanner_observation", fail)
    events = queue.Queue()
    scanner_worker.sqli_assessment_process_entry(
        events, Settings().model_dump(mode="python"),
        "https://example.test/", 1, None,
        "https://example.test/item?id=7&token=secret", "id", "GET",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    error = next(item for item in received if item.get("type") == "error")
    assert error["error_type"] == "RuntimeError"
    assert "transport failed" in error["reason"]
    assert "token=secret" not in error["reason"]
    assert "token=[redacted]" in error["reason"]



def test_sqli_metadata_worker_routes_mysql_error_channel_to_database_only(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.engine import MySQLMetadataResult
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/item.php?id=7"
    baseline = _response(endpoint, b"<html>record</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    captured = {}

    def fake_error_database(url, parameter, request, **kwargs):
        captured.update(kwargs)
        return MySQLMetadataResult(
            database_name="pem_lab", schemas=("pem_lab",), tables=(),
            columns=(), evidence=({"channel": "error-based"},),
            extraction_mode="error-mysql",
        )

    monkeypatch.setattr(sql_engine, "enumerate_mysql_error_database", fake_error_database)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", endpoint, "id", "databases",
        error_dbms="mysql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    metadata = next(item for item in received if item.get("type") == "metadata_result")
    assert metadata["database_name"] == "pem_lab"
    assert metadata["extraction_mode"] == "error-mysql"
    assert metadata["tables"] == []


def test_postgresql_dump_worker_routes_to_postgresql_executor(monkeypatch):
    import queue
    from swarm.engines.scanner import engine as scanner_engine
    from swarm.engines.sql import engine as sql_engine
    from swarm.gui import scanner_worker

    endpoint = "http://127.0.0.1/item.php?id=1"
    baseline = _response(endpoint, b"<html>record</html>")
    monkeypatch.setattr(
        scanner_engine, "fetch_scanner_observation",
        lambda target, url, settings, cookie=None: baseline,
    )
    captured = {}

    def fake_dump(url, parameter, request, **kwargs):
        captured.update(kwargs)
        return (("1", "alice"), ("2", "[NULL]"))

    monkeypatch.setattr(sql_engine, "dump_postgresql_table_data", fake_dump)
    events = queue.Queue()
    scanner_worker.sqli_metadata_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", endpoint, "id", "dump",
        database_name="swarm_lab", table_name="lab_accounts",
        selected_columns=("id", "username"), schema_name="public",
        boolean_true_suffix=" AND 1=1",
        boolean_false_suffix=" AND 1=2",
        boolean_dbms="postgresql",
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    result = next(item for item in received if item.get("type") == "dump_result")
    assert result["columns"] == ["id", "username"]
    assert result["rows"] == [["1", "alice"], ["2", "[NULL]"]]
    assert captured["schema_name"] == "public"
    assert captured["table_name"] == "lab_accounts"
    completed = next(item for item in received if item.get("type") == "explorer_completed")
    assert completed["result_count"] == 2

