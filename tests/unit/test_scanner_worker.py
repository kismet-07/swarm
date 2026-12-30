"""Tests for the isolated SQLi assessment worker."""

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

def test_operator_post_assessment_runs_boolean_probes_against_discovered_form(monkeypatch):
    import json
    import queue
    from urllib.parse import parse_qs
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import sqli_assessment_process_entry

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        return _response(
            url,
            b'<html><form method="post" action="/mutillidae/index.php">'
            b'<input type="text" name="username">'
            b'<input type="password" name="password">'
            b'<input type="submit" name="submit" value="Login">'
            b'</form></html>',
        )

    def fake_post(target, url, settings, method="GET", headers=(), body="", cookie_header=""):
        calls.append((method, url, body))
        value = parse_qs(body).get("username", [""])[0]
        if value.endswith("' OR '1'='1"):
            response = b"<html>matching user</html>"
        elif value.endswith("' OR '1'='2"):
            response = b"<html>no matching user</html>"
        else:
            response = b"<html>matching user</html>"
        return _response(url, response)

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    monkeypatch.setattr(engine, "send_scanner_request", fake_post)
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
    completed = next(item for item in received if item.get("type") == "completed")
    finding = next(item for item in completed["findings"]
                   if item["parameter"] == "username")
    evidence = json.loads(finding["evidence_json"])
    assert evidence["method"] == "POST"
    assert evidence["form_page_url"] == "http://127.0.0.1/mutillidae/search.php"
    assert evidence["detection"] == "active_boolean_differential"
    assert finding["severity"] == "high"
    assert calls
    assert all(method == "POST" for method, _url, _body in calls)
    assert all("password=" in body for _method, _url, body in calls)
    assert all("swarmprobe" in body or "OR" in body for _method, _url, body in calls)
    assert all("answer=" not in body and "challenge" not in body
               for _method, _url, body in calls)
    payload_events = [item for item in received if item.get("type") == "sqli_payload_evidence"]
    assert any(item.get("payload") == "<input>' OR '1'='1" for item in payload_events)
    assert all("<redacted>" not in item.get("payload", "") for item in payload_events)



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

    def fake_assessment(url, parameter, baseline, request, *, dbms=None, payload_callback=None):
        order.append("worker2_probe")
        observed_dbms_profiles.append(dbms)
        if payload_callback is not None:
            payload_callback("boolean", "1 OR 1=1", 1, 200)
        from types import SimpleNamespace
        return SimpleNamespace(findings=())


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
