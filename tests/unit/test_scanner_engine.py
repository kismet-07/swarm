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
        if url.endswith("/dvwa"):
            body = (
                b'<html><a href="/dvwa/page">inside</a>'
                b'<a href="/dvwa-evil">outside-prefix</a>'
                b'<a href="/dvwa/search?q=secret">query</a>'
                b'<a href="https://other.example/">external</a></html>'
            )
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"<html></html>", headers=(("content-type", "text/html"),))

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    result = run_website_scan(Settings(), target, max_pages=10)

    assert calls == ["http://127.0.0.1/dvwa", "http://127.0.0.1/dvwa/page", "http://127.0.0.1/dvwa/search?q=secret"]
    assert result.skipped_out_of_scope >= 2
    assert "http://127.0.0.1/dvwa/search?q=secret" in result.discovered_urls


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


def test_scanner_rejects_page_limit_above_hard_cap():
    import pytest

    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    with pytest.raises(ValueError):
        run_website_scan(Settings(), target, max_pages=251)



def test_scanner_follows_only_in_scope_redirects(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/dvwa"):
            return _response(
                url, status=302, content_type="text/html",
                headers=(("location", "/dvwa/"),),
            )
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    result = run_website_scan(Settings(), target, max_pages=5)
    assert calls == ["http://127.0.0.1/dvwa", "http://127.0.0.1/dvwa/"]
    assert len(result.observations) == 2


def test_scanner_rejects_encoded_path_traversal(monkeypatch):
    import pytest
    from swarm.engines.scanner.engine import _request_url
    from swarm.security.scope import ScopeViolation

    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    with pytest.raises(ScopeViolation):
        _request_url(target, "http://127.0.0.1/dvwa/%2e%2e/admin")



def test_scanner_skips_query_bearing_redirect_without_path_only_request(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append(url)
        if url.endswith("/dvwa"):
            return _response(
                url, status=302, headers=(("location", "/dvwa/login?next=%2Fadmin"),)
            )
        return _response(url, b"unexpected")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    result = run_website_scan(Settings(), target, max_pages=5)

    assert calls == ["http://127.0.0.1/dvwa"]
    assert result.skipped_out_of_scope == 1

def test_scanner_emits_request_start_before_fetch(monkeypatch):
    from swarm.engines.scanner import engine

    events = []

    def fake_fetch(target, url, settings, cookie_header=""):
        events.append(("fetch", url))
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("http://127.0.0.1/dvwa")
    result = run_website_scan(
        Settings(),
        target,
        max_pages=1,
        request_callback=lambda url: events.append(("started", url)),
    )

    assert events == [
        ("started", "http://127.0.0.1/dvwa"),
        ("fetch", "http://127.0.0.1/dvwa"),
    ]
    assert len(result.observations) == 1



def test_scanner_validates_and_passes_cookie_to_every_same_scope_request(monkeypatch):
    from swarm.engines.scanner import engine

    calls = []

    def fake_fetch(target, url, settings, cookie_header=""):
        calls.append((url, cookie_header))
        if url.endswith("/"):
            body = b'<html><a href="/private">private</a></html>'
            return _response(url, body, headers=(("content-type", "text/html"),))
        return _response(url, b"done", content_type="text/plain")

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    target = ScannerTarget.from_url("https://example.com/")
    run_website_scan(
        Settings(), target, max_pages=2,
        cookie_header="sessionid=abc123; csrftoken=xyz",
    )
    assert calls == [
        ("https://example.com/", "sessionid=abc123; csrftoken=xyz"),
        ("https://example.com/private", "sessionid=abc123; csrftoken=xyz"),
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
