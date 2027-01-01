"""Unit tests for the bounded general website scanner."""

from swarm.config import Settings
from swarm.engines.scanner import ScannerObservation, run_website_scan
from swarm.security.scanner_scope import ScannerTarget


def _response(url, body=b"", *, status=200, content_type="text/html", headers=()):
    import hashlib
    return ScannerObservation(
        url=url,
        status_code=status,
        duration_ms=1,
        response_bytes=len(body),
        body_sha256=hashlib.sha256(body).hexdigest(),
        content_type=content_type,
        headers=tuple(headers),
        body=body,
    )


def test_scanner_crawls_same_scope_routes_and_query_endpoints(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/app"):
            body = (
                b'<html><a href="/app/page">inside</a>'
                b'<a href="/app-evil">outside-prefix</a>'
                b'<a href="/app/search?q=secret">query</a>'
                b'<a href="https://other.example/">external</a></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    result = run_website_scan(Settings(), target, max_pages=10)

    crawl_requests = [
        "http://127.0.0.1/app",
        "http://127.0.0.1/app/page",
        "http://127.0.0.1/app/search?q=secret",
    ]
    assert calls[:3] == crawl_requests
    # Active probes belong to Worker 2, not the crawler's request loop.
    # This unit test invokes Worker 1 directly, so it must only crawl.
    assert len(calls) == 3
    assert not any("AND+" in url for url in calls)
    assert ("http://127.0.0.1/app/search", "q") in {
        (item.endpoint, item.parameter) for item in result.get_parameters
    }
    assert result.skipped_out_of_scope >= 2
    assert "http://127.0.0.1/app/search?q=secret" in result.discovered_urls



def test_active_get_error_probe_detects_new_repeatable_mysql_error(monkeypatch):
    from swarm.engines.scanner import engine
    calls, events = [], []
    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        return _response(url, b"You have an error in your SQL syntax" if "%27" in url.lower() or "%22" in url.lower() else b"normal result")
    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    baseline = _response("http://127.0.0.1/app?id=1", b"normal result")
    finding = engine._active_get_error_finding(
        target, "http://127.0.0.1/app?id=1", "id", baseline, Settings(), "",
        payload_callback=lambda *args: events.append(args),
    )
    assert finding is not None
    assert finding.confidence == 65
    assert "Possible error-based" in finding.title
    assert len(calls) == 4 and len(events) == 4
    assert '"detection":"active_error_signal"' in finding.evidence_json
    assert '"payload_values_stored":false' in finding.evidence_json


def test_active_get_error_probe_ignores_preexisting_database_error(monkeypatch):
    from swarm.engines.scanner import engine
    monkeypatch.setattr(engine, "_fetch", lambda target, url, settings, cookie_header="": _response(url, b"You have an error in your SQL syntax"))
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    baseline = _response("http://127.0.0.1/app?id=1", b"You have an error in your SQL syntax")
    assert engine._active_get_error_finding(target, "http://127.0.0.1/app?id=1", "id", baseline, Settings(), "") is None


def test_active_get_error_probe_skips_sensitive_parameters():
    from swarm.engines.scanner import engine
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    baseline = _response("http://127.0.0.1/app?token=abc", b"normal")
    assert engine._active_get_error_finding(target, "http://127.0.0.1/app?token=abc", "token", baseline, Settings(), "") is None


def test_scanner_reports_missing_security_headers(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        return _response(url, b"not html", content_type="text/plain", headers=())

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=1)
    titles = {finding.title for finding in result.findings}

    assert "Missing Strict-Transport-Security header" not in titles
    assert "Missing HTTP Strict-Transport-Security header" in titles
    assert "Missing Content-Security-Policy header" in titles
    assert len(result.observations) == 1


def test_boolean_response_normalization_ignores_rotating_hidden_tokens():
    from swarm.engines.scanner.engine import _normalized_response_digest
    first = _response(
        "http://127.0.0.1/lookup",
        b'<input type="hidden" name="csrf_token" value="first"><p>same result</p>',
    )
    second = _response(
        "http://127.0.0.1/lookup",
        b'<input type="hidden" name="csrf_token" value="second"><p>same result</p>',
    )
    assert _normalized_response_digest(first, ()) == _normalized_response_digest(second, ())
    true_echo = _response("http://127.0.0.1/lookup", b"<p>swarmprobe+OR+1%3D1</p>")
    false_echo = _response("http://127.0.0.1/lookup", b"<p>swarmprobe+OR+1%3D2</p>")
    assert _normalized_response_digest(true_echo, ("swarmprobe OR 1=1",)) == _normalized_response_digest(false_echo, ("swarmprobe OR 1=2",))

def test_scanner_deduplicates_security_header_findings_within_authorized_path(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        if url == "http://127.0.0.1/mutillidae":
            body = b'<a href="/mutillidae/one">one</a><a href="/mutillidae/two">two</a>'
        else:
            body = b"<html>page</html>"
        return _response(url, body)

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/mutillidae/")
    result = run_website_scan(Settings(), target, max_pages=5)
    header_findings = [item for item in result.findings if item.vulnerability_type == "security_misconfiguration"]
    assert len(header_findings) == 4
    assert {item.endpoint for item in header_findings} == {"http://127.0.0.1/mutillidae"}



def test_scanner_rejects_page_limit_above_hard_cap():
    import pytest

    target = ScannerTarget.from_url("http://127.0.0.1/app")
    with pytest.raises(ValueError):
        run_website_scan(Settings(), target, max_pages=251)



def test_scanner_follows_only_in_scope_redirects(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/app"):
            return _response(
                url, status=302, content_type="text/html",
                headers=(("location", "/app/"),),
            )
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    result = run_website_scan(Settings(), target, max_pages=5)
    assert calls == ["http://127.0.0.1/app", "http://127.0.0.1/app/"]
    assert len(result.observations) == 2


def test_scanner_rejects_encoded_path_traversal(monkeypatch):
    import pytest
    from swarm.engines.scanner.engine import _request_url
    from swarm.security.scope import ScopeViolation

    target = ScannerTarget.from_url("http://127.0.0.1/app")
    with pytest.raises(ScopeViolation):
        _request_url(target, "http://127.0.0.1/app/%2e%2e/admin")



def test_scanner_follows_same_scope_query_redirect(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/app"):
            return _response(
                url, status=302, headers=(("location", "/app/login?next=%2Fadmin"),)
            )
        return _response(url, b"unexpected")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    result = run_website_scan(Settings(), target, max_pages=5)

    assert calls == [
        "http://127.0.0.1/app",
        "http://127.0.0.1/app/login?next=%2Fadmin",
    ]
    assert result.skipped_out_of_scope == 0

def test_scanner_emits_request_start_before_fetch(monkeypatch):
    from swarm.engines.scanner import engine

    events = []

    def fake_fetch(target, url, settings, cookie_header=""):
        events.append(("fetch", url))
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/app")
    result = run_website_scan(
        Settings(),
        target,
        max_pages=1,
        request_callback=lambda url: events.append(("started", url)),
    )

    assert events == [
        ("started", "http://127.0.0.1/app"),
        ("fetch", "http://127.0.0.1/app"),
    ]
    assert len(result.observations) == 1



def test_scanner_validates_and_passes_cookie_to_every_same_scope_request(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append((url, cookie_header))
        if url.endswith("/private"):
            body = b'<html><a href="/private/child">private</a></html>'
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/private")
    run_website_scan(
        Settings(), target, max_pages=2,
        cookie_header="sessionid=abc123; csrftoken=xyz",
    )
    assert calls == [
        ("https://example.com/private", "sessionid=abc123; csrftoken=xyz"),
        ("https://example.com/private/child", "sessionid=abc123; csrftoken=xyz"),
    ]


def test_scanner_rejects_cookie_header_injection_and_malformed_pairs():
    import pytest
    from swarm.engines.scanner.engine import validate_cookie_header

    assert validate_cookie_header("") == ""
    assert validate_cookie_header("sessionid=abc123; csrftoken=xyz") == (
        "sessionid=abc123; csrftoken=xyz"
    )
    for invalid in ("sessionid=abc\r\nHost: evil", "missing_equals", "a=1; broken", "a=1\nb=2"):
        with pytest.raises(ValueError):
            validate_cookie_header(invalid)



def test_scanner_sends_cookie_header_on_actual_http_request():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.headers.get("Cookie"))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"authenticated response")

        def log_message(self, format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = ScannerTarget.from_url(f"http://127.0.0.1:{server.server_port}/")
        run_website_scan(
            Settings(), target, max_pages=1,
            cookie_header="sessionid=auth123; security=low",
        )
        assert received == ["sessionid=auth123; security=low"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_scanner_discovers_get_forms_and_static_javascript_endpoints(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/"):
            body = (
                b'<html><form method="get" action="/search"><input name="q"></form>'
                b'<form method="post" action="/submit"><input name="email"></form>'
                b'<script src="/assets/app.js"></script><script>fetch("/api/inline");</script></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        if url.endswith("/assets/app.js"):
            body = b"fetch('/api/profile'); axios.post('/api/update', data);"
            return _response(url, body, content_type="application/javascript")
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    candidates = []
    result = run_website_scan(
        Settings(), target, max_pages=10,
        candidate_callback=lambda method, url, parameters: candidates.append((method, url, parameters)),
    )

    assert ("POST", "https://example.com/submit", ("email",)) in candidates
    assert ("POST", "https://example.com/api/update", ()) in candidates
    assert ("GET", "https://example.com/api/profile", ()) in candidates
    assert ("GET", "https://example.com/api/inline", ()) in candidates
    assert "https://example.com/assets/app.js" in calls
    assert "https://example.com/search" in calls
    assert "https://example.com/api/profile" in calls
    assert "https://example.com/submit" not in calls
    assert "https://example.com/api/update" not in calls
    assert len(result.observations) == len(calls)


def test_scanner_discovers_sitemap_locations(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/sitemap.xml"):
            body = (
                b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                b'<url><loc>https://example.com/hidden-route</loc></url></urlset>'
            )
            return _response(url, body, content_type="application/xml")
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    run_website_scan(Settings(), target, max_pages=10)

    assert "https://example.com/sitemap.xml" in calls
    assert "https://example.com/hidden-route" in calls



def test_scanner_marks_passive_database_error_as_unconfirmed_sql_signal(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        if url.endswith("/"):
            body = b'<html><a href="/search?q=term">search</a></html>'
            return _response(url, body, headers=(("content-type", "text/html"),))
        if "search?q=" in url:
            body = b"You have an error in your SQL syntax near supplied input"
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=4)
    sql_findings = [item for item in result.findings if item.vulnerability_type == "sql_injection"]

    assert len(sql_findings) == 1
    finding = sql_findings[0]
    assert finding.parameter == "q"
    assert finding.severity == "low"
    assert finding.confidence == 55
    assert finding.endpoint == "https://example.com/search"
    assert "unconfirmed triage signal" in finding.summary
    assert '"detection":"passive_database_error_signal"' in finding.evidence_json
    assert "supplied input" not in finding.evidence_json


def test_scanner_does_not_attribute_one_error_to_multiple_query_parameters(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        if url.endswith("/"):
            body = b'<html><a href="/search?q=term&category=books">search</a></html>'
            return _response(url, body, headers=(("content-type", "text/html"),))
        if "search?" in url:
            body = b"You have an error in your SQL syntax near supplied input"
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=4)
    assert not any(item.vulnerability_type == "sql_injection" for item in result.findings)


def test_scanner_does_not_report_sql_signal_without_query_parameter(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        return _response(url, b"ORA-00933: SQL command not properly ended", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=1)
    assert not any(item.vulnerability_type == "sql_injection" for item in result.findings)


def test_scanner_ignores_generic_syntax_error_for_sql_triage(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        return _response(url, b"Syntax error in configuration file", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=1)
    assert not any(item.vulnerability_type == "sql_injection" for item in result.findings)


def test_scanner_builds_deduplicated_get_parameter_inventory_without_values(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        if url.endswith("/"):
            body = (
                b'<html><a href="/search?q=secret&sort=asc">search</a>'
                b'<a href="/search?q=other">duplicate route</a>'
                b'<form method="get" action="/filter?category=private">'
                b'<input name="term"><input type="hidden" name="csrf" value="sensitive"></form>'
                b'<script>fetch("/api/items?cursor=private");</script></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=10)
    inventory = {(item.endpoint, item.parameter) for item in result.get_parameters}

    assert ("https://example.com/search", "q") in inventory
    assert ("https://example.com/search", "sort") in inventory
    assert ("https://example.com/filter", "category") in inventory
    assert ("https://example.com/filter", "term") in inventory
    assert ("https://example.com/filter", "csrf") in inventory
    assert ("https://example.com/api/items", "cursor") in inventory
    assert len(inventory) == len(result.get_parameters)
    assert all("secret" not in item.endpoint and "private" not in item.endpoint
               for item in result.get_parameters)



def test_scanner_discovers_dvwa_low_security_sqli_get_id_parameter(monkeypatch):
    from swarm.engines.scanner import engine

    sql_page = (
        b'<html><body><form action="" method="GET">'
        b'<p><label for="id">User ID:</label>'
        b'<select name="id"><option value="1">1</option></select></p>'
        b'<input type="submit" name="Submit" value="Submit">'
        b'</form></body></html>'
    )

    def fake_fetch(target, url, settings, cookie_header=""):
        if url == "http://127.0.0.1/dvwa":
            body = (
                b'<html><a href="/dvwa/vulnerabilities/sqli/">SQL Injection</a></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        if url == "http://127.0.0.1/dvwa/vulnerabilities/sqli/":
            return _response(url, sql_page, headers=(("content-type", "text/html"),))
        return _response(url, b"", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa/")
    result = run_website_scan(Settings(), target, max_pages=10)

    assert (
        "http://127.0.0.1/dvwa/vulnerabilities/sqli/",
        "id",
    ) in {(item.endpoint, item.parameter) for item in result.get_parameters}
    assert any(
        item.endpoint == "http://127.0.0.1/dvwa/vulnerabilities/sqli/"
        and item.parameter == "id"
        and item.source == "get_form"
        for item in result.get_parameters
    )


def test_scanner_inventories_inline_javascript_get_query_parameters(monkeypatch):
    from swarm.engines.scanner import engine

    def fake_fetch(target, url, settings, cookie_header=""):
        if url.endswith("/"):
            body = (
                b'<html><script>fetch("/api/records?record_id=7");</script></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=10)

    assert (
        "https://example.com/api/records",
        "record_id",
    ) in {(item.endpoint, item.parameter) for item in result.get_parameters}


def test_scanner_inventories_post_form_body_parameters_without_submitting(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/"):
            body = (
                b'<html><form method="post" action="/account/login">'
                b'<input name="username" value="alice">'
                b'<input type="password" name="password" value="secret">'
                b'<input type="hidden" name="csrf_token" value="private-token">'
                b'<input type="submit" name="submit" value="Login">'
                b'</form></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", content_type="text/html")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    result = run_website_scan(Settings(), target, max_pages=10)

    inventory = {(item.endpoint, item.parameter, item.method, item.location)
                 for item in result.post_parameters}
    assert inventory == {
        ("https://example.com/account/login", "username", "POST", "body"),
        ("https://example.com/account/login", "password", "POST", "body"),
        ("https://example.com/account/login", "csrf_token", "POST", "body"),
        ("https://example.com/account/login", "submit", "POST", "body"),
    }
    assert "https://example.com/account/login" not in calls
    assert all("alice" not in repr(item) and "secret" not in repr(item)
               and "private-token" not in repr(item) for item in result.post_parameters)



def test_worker_two_starts_after_worker_one_finishes_discovery(monkeypatch):
    import json
    import queue
    from urllib.parse import parse_qs, urlsplit
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import scanner_process_entry

    calls = []
    baseline = b"<html>record 7</html>"

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url == "http://127.0.0.1/":
            body = b'<html><a href="/item?id=7">item</a></html>'
        elif "/item?" in url:
            value = parse_qs(urlsplit(url).query).get("id", ["7"])[0]
            if "AND 1=1" in value:
                body = baseline
            elif "AND 1=2" in value:
                body = b"<html>no records</html>"
            else:
                body = baseline
        else:
            body = b""
        return _response(url, body, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    events = queue.Queue()
    scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", max_pages=4,
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break

    discovery_done = next(
        i for i, item in enumerate(received)
        if item.get("type") == "worker_stage"
        and item.get("worker") == "discovery"
        and item.get("state") == "completed"
    )
    detection_started = next(
        i for i, item in enumerate(received)
        if item.get("type") == "worker_stage"
        and item.get("worker") == "detection"
        and item.get("state") == "running"
    )
    first_probe = next(i for i, item in enumerate(received)
                       if item.get("type") == "detection_probe")
    assert discovery_done < detection_started < first_probe
    detection_probes = [item for item in received if item.get("type") == "detection_probe"]
    assert detection_probes
    assert all(isinstance(item.get("request_id"), int) and item["request_id"] > 0
               for item in detection_probes)
    payload_evidence = [
        item for item in received
        if item.get("type") == "sqli_payload_evidence" and item.get("condition") == "boolean"
    ]
    assert payload_evidence
    assert all(isinstance(item.get("request_id"), int) and item["request_id"] > 0
               for item in payload_evidence)
    assert all(item["request_id"] <= max(probe["request_id"] for probe in detection_probes)
               for item in payload_evidence)
    assert any("AND 1=1" in parse_qs(urlsplit(url).query).get("id", [""])[0] for url in calls if "/item?" in url)

    completed = next(item for item in received if item.get("type") == "completed")
    finding = next(item for item in completed["findings"] if item["parameter"] == "id")
    evidence = json.loads(finding["evidence_json"])
    assert evidence["detection"] == "active_boolean_differential"
    assert evidence["repeatable"] is True
    # Boolean probe variants are repeatable and bounded. The exact count can
    # grow as additional safe dialect/context alternatives are registered.
    boolean_requests = [url for url in calls if "AND+1%3D" in url]
    assert len(boolean_requests) >= 8
    assert len(boolean_requests) % 2 == 0
    assert "record 7" not in finding["evidence_json"]
    assert not any(item.get("type") == "sqli_probe" for item in received), (
        "Worker 2 must not publish activity events to the operator SQLi workbench."
    )
    payload_evidence = [item for item in received if item.get("type") == "sqli_payload_evidence"]
    assert payload_evidence
    assert any(item["payload"] == "7 AND 1=1" for item in payload_evidence)
    assert all("<redacted>" not in item["payload"] for item in payload_evidence)
    assert all("record 7" not in item["payload"] for item in payload_evidence)
    assert evidence["payload_values_stored"] is False
    assert set(evidence).isdisjoint({"payload", "payloads", "original_value", "response_body"})
    assert isinstance(evidence["baseline_normalized_sha256"], str)
    assert len(evidence["baseline_normalized_sha256"]) == 64


def test_scanner_active_sqli_skips_sensitive_and_non_numeric_get_values(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []
    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url == "http://127.0.0.1/":
            body = (
                b'<html><a href="/item?id=abc&session_id=123&page=next">item</a></html>'
            )
        else:
            body = b"<html>stable</html>"
        return _response(url, body, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/")
    result = run_website_scan(Settings(), target, max_pages=4)
    active_calls = [url for url in calls if "AND+1%3D" in url]
    assert active_calls == []
    assert not any(item.vulnerability_type == "sql_injection"
                   and '"detection":"active_boolean_differential"' in item.evidence_json
                   for item in result.findings)



def test_worker_two_detects_repeatable_boolean_sqli_in_post_search_form(monkeypatch):
    import json
    import queue
    from urllib.parse import parse_qs
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import scanner_process_entry

    def fake_fetch(target, url, settings, cookie_header=""):
        if url == "http://127.0.0.1/":
            body = (b'<html><form method="post" action="/lookup">'
                    b'<input type="hidden" name="page" value="lookup.php">'
                    b'<input type="hidden" name="csrf_token" value="csrf-value">'
                    b'<input type="text" name="username">'
                    b'<input type="radio" name="answer" value="1">'
                    b'<input type="submit" name="client_side_control_challenge_php_submit_button" value="Submit">'
                    b'<input type="submit" name="submit" value="Search">'
                    b'</form></html>')
        else:
            body = b"<html></html>"
        return _response(url, body, headers=(("content-type", "text/html"),))

    def fake_post(target, url, settings, method="GET", headers=(), body="", cookie_header=""):
        fields = parse_qs(body)
        assert fields.get("csrf_token") == ["csrf-value"]
        assert "answer" not in fields
        assert "client_side_control_challenge_php_submit_button" not in fields
        value = fields.get("username", [""])[0]
        if value.endswith("' OR '1'='1"):
            response = b"<html>matching user</html>"
        elif value.endswith("' OR '1'='2"):
            response = b"<html>no matching user</html>"
        else:
            response = b"<html>matching user</html>"
        return _response(url, response, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    monkeypatch.setattr(engine, "send_scanner_request", fake_post)
    events = queue.Queue()
    scanner_process_entry(events, Settings().model_dump(mode="python"), "http://127.0.0.1/", max_pages=4)
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    assert not any(
        item.get("type") == "detection_candidate"
        and item.get("method") == "POST"
        for item in received
    )
    assert all("csrf-value" not in str(item) for item in received)
    summary = next(item for item in received if item.get("type") == "detection_summary")
    assert summary["checked_post"] == 1
    assert summary["post_deferred"] == 0
    assert summary["skipped_unsupported"] >= 1


def test_worker_two_checks_more_than_five_get_inputs_within_budget(monkeypatch):
    import queue
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import scanner_process_entry

    links = ''.join('<a href="/item?id=' + str(number) + '">item</a>' for number in range(1, 8))

    def fake_fetch(target, url, settings, cookie_header=""):
        body = ('<html>' + links + '</html>').encode() if url == "http://127.0.0.1/" else b"<html>stable response</html>"
        return _response(url, body, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    events = queue.Queue()
    scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", max_pages=12,
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    summary = next(item for item in received if item.get("type") == "detection_summary")
    assert summary["total"] == 7
    assert summary["checked"] == 7
    assert summary["skipped_budget"] == 0

def test_worker_two_runs_repeatable_dbms_error_detection(monkeypatch):
    import json
    import queue
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import scanner_process_entry

    def fake_fetch(target, url, settings, cookie_header=""):
        if url == "http://127.0.0.1/":
            body = b'<html><a href="/item?id=7">item</a></html>'
        elif "%27" in url.upper() or "%22" in url.upper():
            body = b"You have an error in your SQL syntax near supplied input"
        else:
            body = b"<html>record 7</html>"
        return _response(url, body, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    events = queue.Queue()
    scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", max_pages=4,
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break

    candidate = next(
        item for item in received
        if item.get("type") == "detection_candidate"
        and json.loads(item["evidence_json"]).get("detection") == "active_error_signal"
    )
    evidence = json.loads(candidate["evidence_json"])
    assert candidate["parameter"] == "id"
    assert candidate["severity"] == "high"
    assert evidence["repeatable"] is True
    assert evidence["payload_values_stored"] is False
    assert len(evidence["probe_statuses"]) == 4
    summary = next(item for item in received if item.get("type") == "detection_summary")
    assert summary["checked"] == 1
    assert summary["skipped_budget"] == 0


def test_independent_worker_two_detects_repeatable_string_boolean_sqli(monkeypatch):
    import json
    import queue
    from urllib.parse import parse_qs, urlsplit
    from swarm.engines.scanner import engine
    from swarm.gui.scanner_worker import scanner_process_entry

    original = "978-1-4028-9462-6"

    def fake_fetch(target, url, settings, cookie_header=""):
        if url == "http://127.0.0.1/":
            body = b'<html><a href="/item?bookisbn=978-1-4028-9462-6">item</a></html>'
        elif "/item?" in url:
            value = parse_qs(urlsplit(url).query).get("bookisbn", [original])[0]
            if value.endswith(" AND 1=1"):
                body = b"<html>matching ISBN record</html>"
            elif value.endswith(" AND 1=2"):
                body = b"<html>no matching records</html>"
            else:
                body = b"<html>matching ISBN record</html>"
        else:
            body = b""
        return _response(url, body, headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    events = queue.Queue()
    scanner_process_entry(
        events, Settings().model_dump(mode="python"),
        "http://127.0.0.1/", max_pages=4,
    )
    received = []
    while True:
        try:
            received.append(events.get_nowait())
        except queue.Empty:
            break
    candidate = next(item for item in received if item.get("type") == "detection_candidate")
    assert candidate["parameter"] == "bookisbn"
    assert candidate["severity"] == "high"
    assert any(item.get("type") == "worker_stage" and item.get("worker") == "detection"
               and item.get("state") == "completed" for item in received)
    completed = next(item for item in received if item.get("type") == "completed")
    finding = next(item for item in completed["findings"] if item["parameter"] == "bookisbn")
    evidence = json.loads(finding["evidence_json"])
    assert evidence["context"] == "unquoted_token"
    assert evidence["technique"] == "unquoted_token_boolean_pair"
    assert evidence["repeatable"] is True
    payload_events = [item for item in received if item.get("type") == "sqli_payload_evidence"]
    assert any(item.get("payload") == "978-1-4028-9462-6 AND 1=1" for item in payload_events)
    assert all("<redacted>" not in item.get("payload", "") for item in payload_events)
    assert original not in finding["evidence_json"]


def test_run_website_scan_publishes_observed_baselines_to_detection_worker(monkeypatch):
    from swarm.engines.scanner.engine import run_website_scan, ScannerObservation
    from swarm.security.scanner_scope import ScannerTarget
    from swarm.config import Settings

    observation = ScannerObservation(
        url="http://127.0.0.1/item?id=7", status_code=200, duration_ms=1,
        response_bytes=2, body_sha256="a" * 64, content_type="text/html",
        headers=(("content-type", "text/html"),), body=b"ok",
    )
    monkeypatch.setattr("swarm.engines.scanner.engine._fetch", lambda *args, **kwargs: observation)
    published = []
    run_website_scan(
        Settings(), ScannerTarget.from_url("http://127.0.0.1/"), max_pages=1,
        start_url="http://127.0.0.1/item?id=7",
        detection_callback=lambda url, baseline, pairs: published.append((url, baseline, pairs)),
    )
    assert len(published) == 1
    assert published[0][0] == observation.url
    assert published[0][1] is observation
    assert published[0][2] == (("id", "7"),)


def test_scanner_discovers_unlinked_common_get_parameter_on_reachable_root(monkeypatch):
    from urllib.parse import urlsplit
    from swarm.engines.scanner import engine

    calls = []
    candidates = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        return _response(
            url, b"<html><body>reachable</body></html>",
            headers=(("content-type", "text/html"),),
        )

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/")
    result = run_website_scan(
        Settings(), target, max_pages=20,
        candidate_callback=lambda method, url, names: candidates.append((method, url, names)),
    )

    guessed_url = "http://127.0.0.1/?id=1"
    assert guessed_url in calls
    assert all("&" not in urlsplit(url).query for url in calls)
    assert ("GET", guessed_url, ("id",)) in candidates
    assert (
        "http://127.0.0.1/", "id", "parameter_wordlist"
    ) in {(item.endpoint, item.parameter, item.source) for item in result.get_parameters}
