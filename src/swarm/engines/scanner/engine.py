"""Bounded same-scope discovery, GET crawling, and SQL injection assessment.

The worker discovers HTML routes, GET form actions, JavaScript endpoint
candidates, robots.txt declarations, and sitemap locations. It displays but
does not submit non-GET form/API candidates. Redirects and every request are
revalidated against the exact target scope and use DNS-pinned sockets.
Security-header checks are passive. Active SQLi checks use bounded, repeatable boolean and error-signal probes
only for observed GET parameters.
"""
from __future__ import annotations

import hashlib
import json
import http.client
import ipaddress
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from swarm.engines.sql.signals import analyze_sql_error_signals

from swarm.config import Settings
from swarm.engines.discovery import (
    parse_html_document,
    parse_javascript_endpoints,
    parse_robots_txt,
    parse_sitemap_xml,
)
from swarm.security.scanner_scope import ScannerTarget
from swarm.security.scope import ScopeViolation

_MAX_PAGES = 250
_MAX_DEPTH = 5
_MAX_LINKS_PER_PAGE = 1000
_MAX_QUEUED_URLS = 5000
_MAX_SCRIPT_FETCHES = 100
_MAX_URL_LENGTH = 2048
_MAX_ACTIVE_SQLI_REQUESTS = 40
_MAX_ACTIVE_SQLI_PARAMETERS = 5
_SENSITIVE_PARAMETER = re.compile(r"(?:pass(?:word)?|secret|token|csrf|session|auth|cookie|api[_-]?key|credential)", re.I)
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HTTP Strict-Transport-Security header", "medium"),
    "content-security-policy": ("Missing Content-Security-Policy header", "medium"),
    "x-content-type-options": ("Missing X-Content-Type-Options header", "low"),
    "referrer-policy": ("Missing Referrer-Policy header", "low"),
    "permissions-policy": ("Missing Permissions-Policy header", "low"),
}


@dataclass(frozen=True, slots=True)
class ScannerObservation:
    url: str
    status_code: int
    duration_ms: int
    response_bytes: int
    body_sha256: str
    content_type: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True, slots=True)
class ScannerFinding:
    vulnerability_type: str
    title: str
    severity: str
    confidence: int
    endpoint: str
    parameter: str
    summary: str
    evidence_json: str = "{}"


@dataclass(frozen=True, slots=True)
class ScannerParameter:
    """A value-redacted parameter candidate associated with an endpoint."""
    endpoint: str
    parameter: str
    source: str
    method: str = "GET"
    location: str = "query"
    input_type: str = ""


@dataclass(frozen=True, slots=True)
class ScannerResult:
    target_url: str
    observations: tuple[ScannerObservation, ...]
    findings: tuple[ScannerFinding, ...]
    discovered_urls: tuple[str, ...]
    skipped_out_of_scope: int
    get_parameters: tuple[ScannerParameter, ...] = ()
    post_parameters: tuple[ScannerParameter, ...] = ()


def _resolve_pinned_ip(target: ScannerTarget) -> str:
    if target.is_ip_literal:
        return target.host
    try:
        records = socket.getaddrinfo(
            target.host, target.port, family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise ScopeViolation("Target DNS resolution failed.") from exc
    addresses: list[str] = []
    for record in records:
        raw = record[4][0]
        if "%" in raw:
            raise ScopeViolation("Scoped DNS addresses are not permitted.")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ScopeViolation("DNS returned an invalid address.") from exc
        if target.is_loopback:
            if not address.is_loopback:
                raise ScopeViolation("Loopback target resolved outside loopback.")
        elif not address.is_global or address.is_multicast or address.is_unspecified:
            raise ScopeViolation("Target DNS resolved to a non-public address; request blocked.")
        value = address.compressed
        if value not in addresses:
            addresses.append(value)
    if not addresses:
        raise ScopeViolation("Target DNS returned no usable addresses.")
    return addresses[0]


def _request_url(target: ScannerTarget, url: str) -> tuple[str, str]:
    if not isinstance(url, str) or len(url) > _MAX_URL_LENGTH:
        raise ScopeViolation("Discovered URL is empty or too long.")
    try:
        parts = urlsplit(url)
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeViolation("Discovered URL is malformed.") from exc
    host = parts.hostname
    if (
        parts.scheme != target.scheme or host is None
        or host.lower() != target.host.lower() or port != target.port
        or parts.username is not None or parts.password is not None
        or parts.fragment
    ):
        raise ScopeViolation("Discovered URL is outside the exact authorized host and port.")
    path = parts.path or "/"
    if (not path.isascii() or re.search(r"%(?![0-9a-fA-F]{2})", path)
            or re.search(r"%(?:2e|2f|5c|00)", path, re.I)
            or any(segment in {".", ".."} for segment in path.split("/"))):
        raise ScopeViolation("Discovered path contains ambiguous or encoded traversal characters.")
    if not target.allows_path(path):
        raise ScopeViolation("Discovered URL is outside the authorized path prefix.")
    request_target = path
    if parts.query:
        request_target += "?" + parts.query
    if len(request_target) > _MAX_URL_LENGTH:
        raise ScopeViolation("Discovered request target is too long.")
    return request_target, path


def validate_cookie_header(value: str | None) -> str:
    """Validate a user-supplied Cookie header without persisting or logging it."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Cookie header is invalid or exceeds 4096 characters.")
    if not value.isascii() or any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
        raise ValueError("Cookie header contains invalid control or non-ASCII characters.")
    pair = r"[A-Za-z0-9!#$%&'*+.^_|~-]+=[^\s;,\x00-\x1f\x7f]+"
    if not re.fullmatch(pair + r"(?:;\s*" + pair + r")*", value):
        raise ValueError("Enter cookies as name=value pairs separated by semicolons.")
    return value


def _fetch(
    target: ScannerTarget, url: str, settings: Settings, cookie_header: str = ""
) -> ScannerObservation:
    request_target, _path = _request_url(target, url)
    pinned_ip = _resolve_pinned_ip(target)
    started = time.monotonic()
    raw_socket: socket.socket | None = None
    tls_socket: ssl.SSLSocket | None = None
    response: http.client.HTTPResponse | None = None
    try:
        raw_socket = socket.create_connection((pinned_ip, target.port), timeout=settings.http_timeout_seconds)
        if target.scheme == "https":
            tls_socket = ssl.create_default_context().wrap_socket(raw_socket, server_hostname=target.host)
            connection_socket = tls_socket
        else:
            connection_socket = raw_socket
        host_header = f"[{target.host}]" if ":" in target.host else target.host
        default_port = 443 if target.scheme == "https" else 80
        if target.port != default_port:
            host_header += f":{target.port}"
        request = (
            f"GET {request_target} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: SWARM-WebsiteScanner/0.1\r\n"
            "Accept: text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5\r\n"
            "Accept-Encoding: identity\r\n"
            + (f"Cookie: {cookie_header}\r\n" if cookie_header else "")
            + "Connection: close\r\n\r\n"
        ).encode("ascii")
        connection_socket.sendall(request)
        response = http.client.HTTPResponse(connection_socket)
        response.begin()
        body = response.read(settings.max_response_bytes + 1)
        if len(body) > settings.max_response_bytes:
            body = body[:settings.max_response_bytes]
        headers = tuple((name.lower(), value[:2048]) for name, value in response.getheaders()[:100])
        content_type = response.getheader("Content-Type", "")[:256]
        elapsed = round((time.monotonic() - started) * 1000)
        return ScannerObservation(
            url=url, status_code=response.status, duration_ms=elapsed,
            response_bytes=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
            content_type=content_type, headers=headers, body=body,
        )
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Scanner HTTP request failed: {type(exc).__name__}.") from exc
    finally:
        if response is not None:
            response.close()
        if tls_socket is not None:
            tls_socket.close()
        elif raw_socket is not None:
            raw_socket.close()



def _active_get_boolean_finding(
    target: ScannerTarget,
    url: str,
    parameter: str,
    baseline: ScannerObservation,
    settings: Settings,
    cookie_header: str,
    payload_callback=None,
) -> ScannerFinding | None:
    """Run repeatable boolean differentials for numeric and quoted-string GET contexts."""
    try:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
    except ValueError:
        return None
    if not parameter or _SENSITIVE_PARAMETER.search(parameter):
        return None
    selected = next(
        ((index, value) for index, (name, value) in enumerate(pairs) if name == parameter),
        None,
    )
    if selected is None:
        return None
    index, original = selected
    if not original or len(original) > 128 or not original.isascii():
        return None

    # Independently authored, low-impact boolean probes. The string context
    # deliberately supports identifiers such as hyphenated ISBN values.
    if original.isdigit() and len(original) <= 12:
        context = "numeric"
        true_suffix, false_suffix = " AND 1=1", " AND 1=2"
    elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", original):
        context = "single_quoted_string"
        true_suffix, false_suffix = "' AND '1'='1", "' AND '1'='2"
    else:
        return None

    def variant_url(suffix: str) -> str:
        changed = list(pairs)
        changed[index] = (parameter, original + suffix)
        candidate = urlunsplit((
            parts.scheme, parts.netloc, parts.path or "/", urlencode(changed), ""
        ))
        _request_url(target, candidate)
        return candidate

    true_payload = original + true_suffix
    false_payload = original + false_suffix
    try:
        true_url = variant_url(true_suffix)
        false_url = variant_url(false_suffix)
        true_observations = []
        false_observations = []
        for repetition in (1, 2):
            true_observation = _fetch(target, true_url, settings, cookie_header)
            true_observations.append(true_observation)
            if payload_callback is not None:
                payload_callback("GET", parameter, true_payload, "true", repetition, true_observation.status_code)
            false_observation = _fetch(target, false_url, settings, cookie_header)
            false_observations.append(false_observation)
            if payload_callback is not None:
                payload_callback("GET", parameter, false_payload, "false", repetition, false_observation.status_code)
    except (RuntimeError, ScopeViolation, ValueError):
        return None

    def normalized_digest(observation: ScannerObservation, tested_value: str) -> str:
        body = observation.body.decode("utf-8", errors="replace")
        for value in (tested_value, original):
            if value:
                body = body.replace(value, "<SWARM-TEST-VALUE>")
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    baseline_digest = normalized_digest(baseline, original)
    true_digests = tuple(
        normalized_digest(item, true_payload) for item in true_observations
    )
    false_digests = tuple(
        normalized_digest(item, false_payload) for item in false_observations
    )
    stable_status = all(
        item.status_code == baseline.status_code
        for item in (*true_observations, *false_observations)
    )
    repeatable = (
        true_digests[0] == true_digests[1]
        and false_digests[0] == false_digests[1]
    )
    differential = (
        true_digests[0] == baseline_digest
        and false_digests[0] != baseline_digest
        and true_digests[0] != false_digests[0]
    )
    if not (stable_status and repeatable and differential):
        return None

    endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    evidence = {
        "method": "GET",
        "detection": "active_boolean_differential",
        "technique": f"{context}_boolean_pair",
        "context": context,
        "baseline_status": baseline.status_code,
        "true_statuses": [item.status_code for item in true_observations],
        "false_statuses": [item.status_code for item in false_observations],
        "baseline_normalized_sha256": baseline_digest,
        "true_normalized_sha256": list(true_digests),
        "false_normalized_sha256": list(false_digests),
        "repeatable": True,
        "payload_values_stored": False,
    }
    return ScannerFinding(
        vulnerability_type="sql_injection",
        title=f"Boolean-based SQL injection (GET, {context.replace('_', ' ')})",
        severity="high",
        confidence=90,
        endpoint=endpoint,
        parameter=parameter,
        summary=(
            f"A GET parameter produced a repeatable true/false response difference "
            f"using the {context.replace('_', ' ')} context. The true condition "
            "matched the baseline and the false condition differed across two runs."
        ),
        evidence_json=json.dumps(evidence, separators=(",", ":")),
    )


def _active_get_error_finding(
    target: ScannerTarget,
    url: str,
    parameter: str,
    baseline: ScannerObservation,
    settings: Settings,
    cookie_header: str,
    payload_callback=None,
) -> ScannerFinding | None:
    """Identify repeatable DBMS error signals newly introduced by quote probes."""
    try:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
    except ValueError:
        return None
    if not parameter or _SENSITIVE_PARAMETER.search(parameter):
        return None
    selected = next(
        ((index, value) for index, (name, value) in enumerate(pairs) if name == parameter),
        None,
    )
    if selected is None:
        return None
    index, original = selected
    if not original or len(original) > 128 or not original.isascii():
        return None
    baseline_signals = analyze_sql_error_signals(
        baseline.body.decode("utf-8", errors="replace")
    ).signals
    baseline_keys = {(item.vendor, item.signature) for item in baseline_signals}
    detected = {}
    statuses = []
    for suffix, condition in (("'", "single_quote"), ('"', "double_quote")):
        changed = list(pairs)
        changed[index] = (parameter, original + suffix)
        candidate = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(changed), ""))
        try:
            _request_url(target, candidate)
            observations = []
            for repetition in (1, 2):
                observation = _fetch(target, candidate, settings, cookie_header)
                observations.append(observation)
                statuses.append(observation.status_code)
                if payload_callback is not None:
                    payload_callback("GET", parameter, original + suffix, f"error_{condition}", repetition, observation.status_code)
        except (RuntimeError, ScopeViolation, ValueError):
            return None
        first = {(x.vendor, x.signature): x for x in analyze_sql_error_signals(observations[0].body.decode("utf-8", errors="replace")).signals}
        second = {(x.vendor, x.signature): x for x in analyze_sql_error_signals(observations[1].body.decode("utf-8", errors="replace")).signals}
        for key in first.keys() & second.keys():
            if key not in baseline_keys:
                detected[key] = first[key]
    if not detected:
        return None
    vendors = sorted({signal.vendor for signal in detected.values()})
    endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    evidence = {
        "method": "GET",
        "detection": "active_error_signal",
        "technique": "repeatable_quote_error_probe",
        "dbms_signals": [{"vendor": x.vendor, "signature": x.signature} for x in detected.values()],
        "baseline_dbms_signals": [{"vendor": x.vendor, "signature": x.signature} for x in baseline_signals],
        "probe_statuses": statuses,
        "repeatable": True,
        "payload_values_stored": False,
        "confirmation": "candidate_requires_independent_verification",
    }
    return ScannerFinding(
        vulnerability_type="sql_injection",
        title=f"Possible error-based SQL injection ({', '.join(vendors)})",
        severity="medium",
        confidence=65,
        endpoint=endpoint,
        parameter=parameter,
        summary="A DBMS-specific error signature appeared after a quote probe, was absent from baseline, and repeated. This is a candidate requiring independent verification.",
        evidence_json=json.dumps(evidence, separators=(",", ":")),
    )


def run_website_scan(
    settings: Settings,
    target: ScannerTarget,
    *,
    max_pages: int = _MAX_PAGES,
    progress_callback=None,
    request_callback=None,
    candidate_callback=None,
    cookie_header: str | None = None,
    start_url: str | None = None,
    payload_callback=None,
) -> ScannerResult:
    """Discover and crawl bounded same-scope pages, scripts, forms and sitemaps."""
    cookie_header = validate_cookie_header(cookie_header)
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= _MAX_PAGES:
        raise ValueError(f"max_pages must be between 1 and {_MAX_PAGES}")

    initial_url = start_url or target.target_url
    _request_url(target, initial_url)
    queue: deque[tuple[str, int]] = deque([(initial_url, 0)])
    queued = {initial_url}
    visited: set[str] = set()
    observations: list[ScannerObservation] = []
    findings: dict[tuple[str, str], ScannerFinding] = {}
    get_parameter_inventory: dict[tuple[str, str], ScannerParameter] = {}
    post_parameter_inventory: dict[tuple[str, str], ScannerParameter] = {}
    skipped = 0
    script_fetches = 0
    sql_findings_added = 0
    _MAX_SQL_TRIAGE_FINDINGS = 250
    _MAX_GET_PARAMETER_CANDIDATES = 10000
    active_sqli_requests = 0
    active_sqli_parameters = 0

    # Standard discovery files are queued after the root page so the entry
    # point is always assessed first. Robots rules are metadata, not permission.
    for path in ("/robots.txt", "/sitemap.xml"):
        candidate = urlunsplit((target.scheme, urlsplit(target.target_url).netloc, path, "", ""))
        try:
            _request_url(target, candidate)
        except ScopeViolation:
            continue
        if candidate not in queued:
            queued.add(candidate)
            queue.append((candidate, 0))

    def record_post_parameters(raw_url: str, parameters, source: str) -> None:
        """Store POST form field names and types without retaining field values."""
        try:
            parts = urlsplit(raw_url)
            _request_url(target, raw_url)
        except (ScopeViolation, ValueError):
            return
        endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        for item in parameters:
            name = getattr(item, "name", None)
            location = getattr(item, "location", "body")
            input_type = getattr(item, "input_type", "")
            if (not isinstance(name, str) or not name or len(name) > 256
                    or location != "body"
                    or any(ord(char) < 0x20 or ord(char) == 0x7f for char in name)):
                continue
            key = (endpoint, name)
            if key in post_parameter_inventory:
                continue
            if len(post_parameter_inventory) >= _MAX_GET_PARAMETER_CANDIDATES:
                return
            post_parameter_inventory[key] = ScannerParameter(
                endpoint, name, source, "POST", "body", input_type[:64]
            )

    def record_get_parameters(raw_url: str, names, source: str) -> None:
        """Store only endpoint paths and parameter names, never query values."""
        try:
            parts = urlsplit(raw_url)
            _request_url(target, raw_url)
        except (ScopeViolation, ValueError):
            return
        endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        for name in names:
            if (not isinstance(name, str) or not name or len(name) > 256
                    or any(ord(char) < 0x20 or ord(char) == 0x7f for char in name)):
                continue
            key = (endpoint, name)
            if key in get_parameter_inventory:
                continue
            if len(get_parameter_inventory) >= _MAX_GET_PARAMETER_CANDIDATES:
                return
            get_parameter_inventory[key] = ScannerParameter(endpoint, name, source)

    while queue and len(observations) < max_pages:
        url, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        try:
            current_query_names = tuple(name for name, _value in parse_qsl(
                urlsplit(url).query, keep_blank_values=True, max_num_fields=256
            ))
            record_get_parameters(url, current_query_names, "visited_url")
        except ValueError:
            pass
        if request_callback is not None:
            request_callback(url)
        try:
            observation = _fetch(target, url, settings, cookie_header)
        except RuntimeError:
            skipped += 1
            continue
        observations.append(observation)
        if progress_callback is not None:
            progress_callback(len(observations), max_pages, url, observation.status_code)

        response_headers = {name: value for name, value in observation.headers}
        for header, (title, severity) in _SECURITY_HEADERS.items():
            if header == "strict-transport-security" and target.scheme != "https":
                continue
            if header not in response_headers:
                findings[(url, header)] = ScannerFinding(
                    vulnerability_type="security_misconfiguration",
                    title=title,
                    severity=severity,
                    confidence=95,
                    endpoint=url,
                    parameter="",
                    summary=f"The response from {urlsplit(url).netloc} did not include {header}.",
                )

        if observation.status_code in _REDIRECT_STATUSES:
            location = response_headers.get("location")
            if location and len(location) <= _MAX_URL_LENGTH:
                redirected = urljoin(url, location)
                try:
                    _request_url(target, redirected)
                except ScopeViolation:
                    skipped += 1
                else:
                    if redirected not in queued and len(queued) < _MAX_QUEUED_URLS:
                        queued.add(redirected)
                        queue.appendleft((redirected, depth))
            continue

        media_type = observation.content_type.split(";", 1)[0].strip().lower()
        decoded_body = observation.body.decode("utf-8", errors="replace")

        # Active SQLi tests numeric and simple quoted-string values observed in
        # actual crawled GET URLs. Form-only candidates and POST inputs are not sent.
        if active_sqli_requests < _MAX_ACTIVE_SQLI_REQUESTS and active_sqli_parameters < _MAX_ACTIVE_SQLI_PARAMETERS:
            try:
                observed_pairs = parse_qsl(
                    urlsplit(url).query, keep_blank_values=True, max_num_fields=256
                )
            except ValueError:
                observed_pairs = []
            tested_names = set()
            for parameter_name, parameter_value in observed_pairs:
                if (active_sqli_requests >= _MAX_ACTIVE_SQLI_REQUESTS
                        or active_sqli_parameters >= _MAX_ACTIVE_SQLI_PARAMETERS):
                    break
                if (parameter_name in tested_names or not parameter_value.isascii()
                        or not parameter_value or len(parameter_value) > 128
                        or not (parameter_value.isdigit() or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", parameter_value))
                        or _SENSITIVE_PARAMETER.search(parameter_name)):
                    continue
                tested_names.add(parameter_name)
                active_sqli_parameters += 1
                active_sqli_requests += 4
                active_finding = _active_get_boolean_finding(
                    target, url, parameter_name, observation, settings, cookie_header,
                    payload_callback=payload_callback,
                )
                if active_finding is not None:
                    findings[(url, f"active-sqli:{parameter_name}")] = active_finding


        # Passive SQL-error triage only. No SQL payloads are sent and no forms
        # are submitted. A response error is an unconfirmed signal, not proof.
        try:
            query_parameters = tuple(dict.fromkeys(
                name for name, _value in parse_qsl(
                    urlsplit(url).query, keep_blank_values=True, max_num_fields=256
                )
                if name and len(name) <= 128
                and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in name)
            ))
            sql_analysis = analyze_sql_error_signals(decoded_body)
        except (TypeError, ValueError):
            query_parameters = ()
            sql_analysis = None
        if query_parameters and sql_analysis is not None:
            parts = urlsplit(url)
            evidence_endpoint = urlunsplit(
                (parts.scheme, parts.netloc, parts.path or "/", "", "")
            )
            for signal in sql_analysis.signals:
                if sql_findings_added >= _MAX_SQL_TRIAGE_FINDINGS:
                    break
                for parameter_name in query_parameters:
                    if sql_findings_added >= _MAX_SQL_TRIAGE_FINDINGS:
                        break
                    finding_key = (url, f"sqli:{parameter_name}:{signal.signature}")
                    evidence_json = json.dumps({
                        "method": "GET",
                        "detection": "passive_database_error_signal",
                        "vendor": signal.vendor,
                        "signature": signal.signature,
                        "response_body_sha256": observation.body_sha256,
                    }, separators=(",", ":"))
                    findings[finding_key] = ScannerFinding(
                        vulnerability_type="sql_injection",
                        title=f"Database error signal ({signal.vendor})",
                        severity="low",
                        confidence=signal.confidence,
                        endpoint=evidence_endpoint,
                        parameter=parameter_name,
                        summary=(
                            f"The response contained an explicit {signal.vendor} database-error "
                            f"signature while the URL included parameter '{parameter_name}'. "
                            "This is an unconfirmed triage signal; independently verify "
                            "parameter influence before treating it as SQL injection."
                        ),
                        evidence_json=evidence_json,
                    )
                    sql_findings_added += 1

        if urlsplit(url).path.lower().endswith("/robots.txt"):
            try:
                robots = parse_robots_txt(decoded_body, url)
            except (TypeError, ValueError):
                robots = None
            if robots is not None:
                for sitemap_url in robots.sitemaps:
                    try:
                        _request_url(target, sitemap_url)
                    except ScopeViolation:
                        skipped += 1
                        continue
                    if sitemap_url not in queued and len(queued) < _MAX_QUEUED_URLS:
                        queued.add(sitemap_url)
                        queue.append((sitemap_url, 0))
            continue

        if media_type in {"application/xml", "text/xml"} or urlsplit(url).path.lower().endswith(".xml"):
            try:
                sitemap = parse_sitemap_xml(decoded_body, url)
            except (TypeError, ValueError):
                sitemap = None
            if sitemap is not None:
                for location in sitemap.locations:
                    try:
                        _request_url(target, location)
                    except ScopeViolation:
                        skipped += 1
                        continue
                    if location not in queued and len(queued) < _MAX_QUEUED_URLS:
                        queued.add(location)
                        queue.append((location, 0))
            continue

        if depth >= _MAX_DEPTH:
            continue

        if media_type in {"application/javascript", "text/javascript", "application/x-javascript"} or urlsplit(url).path.lower().endswith(".js"):
            try:
                js_candidates = parse_javascript_endpoints(decoded_body, url)
            except (TypeError, ValueError):
                continue
            for candidate in js_candidates:
                try:
                    _request_url(target, candidate.url)
                except ScopeViolation:
                    skipped += 1
                    continue
                if candidate.method == "GET":
                    record_get_parameters(candidate.url, (item.name for item in candidate.parameters), "javascript")
                if candidate_callback is not None:
                    candidate_callback(candidate.method, candidate.url, tuple(item.name for item in candidate.parameters))
                if candidate.method == "GET" and candidate.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                    queued.add(candidate.url)
                    queue.append((candidate.url, depth + 1))
            continue

        if media_type not in {"text/html", "application/xhtml+xml"}:
            continue

        try:
            document = parse_html_document(decoded_body, url)
        except (TypeError, ValueError):
            continue

        # Fetch same-scope script resources, then parse their static endpoint
        # references. Dynamic JavaScript is intentionally not executed.
        script_refs = re.findall(
            r"""<script\b[^>]*\bsrc\s*=\s*['"]([^'"]{1,2048})['"]""",
            decoded_body,
            flags=re.IGNORECASE,
        )
        for raw_script in script_refs:
            if script_fetches >= _MAX_SCRIPT_FETCHES:
                break
            script_url = urljoin(url, raw_script)
            try:
                _request_url(target, script_url)
            except ScopeViolation:
                skipped += 1
                continue
            if script_url not in queued and len(queued) < _MAX_QUEUED_URLS:
                queued.add(script_url)
                queue.append((script_url, depth + 1))
                script_fetches += 1

        # Parse inline JavaScript without executing it. Dynamic expressions are
        # ignored by the bounded static endpoint parser.
        inline_scripts = re.findall(
            r"""<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>""",
            decoded_body,
            flags=re.IGNORECASE | re.DOTALL,
        )
        for inline_source in inline_scripts[:_MAX_SCRIPT_FETCHES]:
            try:
                js_candidates = parse_javascript_endpoints(inline_source, url)
            except (TypeError, ValueError):
                continue
            for candidate in js_candidates:
                try:
                    _request_url(target, candidate.url)
                except ScopeViolation:
                    skipped += 1
                    continue
                if candidate.method == "GET":
                    record_get_parameters(candidate.url, (item.name for item in candidate.parameters), "javascript")
                if candidate_callback is not None:
                    candidate_callback(candidate.method, candidate.url, tuple(item.name for item in candidate.parameters))
                if candidate.method == "GET" and candidate.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                    queued.add(candidate.url)
                    queue.append((candidate.url, depth + 1))

        # GET forms are discoverable and can be crawled. POST/PUT/etc forms
        # are displayed as candidates but never submitted by this discovery worker.
        for form in document.forms:
            try:
                _request_url(target, form.url)
            except ScopeViolation:
                skipped += 1
                continue
            if form.method == "GET":
                record_get_parameters(form.url, (item.name for item in form.parameters), "get_form")
            elif form.method == "POST":
                record_post_parameters(form.url, form.parameters, "form")
            if candidate_callback is not None:
                candidate_callback(form.method, form.url, tuple(item.name for item in form.parameters))
            if form.method == "GET" and form.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                queued.add(form.url)
                queue.append((form.url, depth + 1))

        for candidate in document.links[:_MAX_LINKS_PER_PAGE]:
            try:
                _request_url(target, candidate.url)
            except ScopeViolation:
                skipped += 1
                continue
            record_get_parameters(candidate.url, (item.name for item in candidate.parameters), "link")
            if candidate.url not in queued and len(queued) < _MAX_QUEUED_URLS:
                queued.add(candidate.url)
                queue.append((candidate.url, depth + 1))

    return ScannerResult(
        target_url=target.target_url,
        observations=tuple(observations),
        findings=tuple(findings.values()),
        discovered_urls=tuple(sorted(visited)),
        skipped_out_of_scope=skipped,
        get_parameters=tuple(get_parameter_inventory.values()),
        post_parameters=tuple(post_parameter_inventory.values()),
    )


def fetch_scanner_observation(target: ScannerTarget, url: str, settings: Settings, cookie_header: str = "") -> ScannerObservation:
    """Public scoped transport entry point for specialized assessment engines."""
    return _fetch(target, url, settings, cookie_header)


_REQUEST_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_|~0-9A-Za-z-]{1,128}$")
_FORBIDDEN_REQUEST_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection",
    "proxy-connection", "keep-alive", "upgrade", "cookie",
}


def validate_replay_headers(raw_headers: str) -> tuple[tuple[str, str], ...]:
    """Parse user headers without permitting request framing or host overrides."""
    if not isinstance(raw_headers, str) or len(raw_headers) > 16384:
        raise ValueError("Request headers exceed the 16 KiB limit.")
    parsed: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in raw_headers.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError("Each request header must use Name: value format.")
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        lowered = name.lower()
        if (not _REQUEST_HEADER_NAME.fullmatch(name)
                or lowered in _FORBIDDEN_REQUEST_HEADERS
                or lowered.startswith("proxy-") or lowered in seen
                or not value.isascii()
                or any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7f for char in value)
                or len(value) > 4096):
            raise ValueError("A request header is invalid, duplicated, or restricted.")
        seen.add(lowered)
        parsed.append((name, value))
        if len(parsed) > 64:
            raise ValueError("A maximum of 64 request headers is allowed.")
    return tuple(parsed)


def send_scanner_request(
    target: ScannerTarget, url: str, settings: Settings, method: str = "GET",
    headers: tuple[tuple[str, str], ...] = (), body: str = "", cookie_header: str = "",
) -> ScannerObservation:
    """Send one manually requested, bounded, in-scope HTTP request; never follow redirects."""
    method = method.upper() if isinstance(method, str) else ""
    if method not in {"GET", "POST", "HEAD", "OPTIONS"}:
        raise ValueError("Request Editor currently supports GET, POST, HEAD, and OPTIONS.")
    if not isinstance(body, str) or len(body.encode("utf-8")) > min(settings.max_response_bytes, 1048576):
        raise ValueError("Request body exceeds the 1 MiB/request limit.")
    if method in {"GET", "HEAD"} and body:
        raise ValueError(f"{method} requests cannot contain a request body in this version.")
    if not isinstance(headers, tuple) or len(headers) > 64:
        raise ValueError("A maximum of 64 request headers is allowed.")
    raw_headers = "\n".join(
        f"{name}: {value}" for name, value in headers
        if isinstance(name, str) and isinstance(value, str)
    )
    if len(raw_headers.splitlines()) != len(headers):
        raise ValueError("Invalid request header collection.")
    headers = validate_replay_headers(raw_headers)
    checked_cookie = validate_cookie_header(cookie_header)
    request_target, _path = _request_url(target, url)
    pinned_ip = _resolve_pinned_ip(target)
    started = time.monotonic()
    raw_socket = None
    tls_socket = None
    response = None
    try:
        raw_socket = socket.create_connection((pinned_ip, target.port), timeout=settings.http_timeout_seconds)
        if target.scheme == "https":
            tls_socket = ssl.create_default_context().wrap_socket(raw_socket, server_hostname=target.host)
            connection_socket = tls_socket
        else:
            connection_socket = raw_socket
        host_header = f"[{target.host}]" if ":" in target.host else target.host
        default_port = 443 if target.scheme == "https" else 80
        if target.port != default_port:
            host_header += f":{target.port}"
        request_headers = [
            ("Host", host_header), ("User-Agent", "SWARM-RequestEditor/0.1"),
            ("Accept", "*/*"), ("Accept-Encoding", "identity"), ("Connection", "close"),
        ]
        for pair in headers:
            if (not isinstance(pair, tuple) or len(pair) != 2
                    or not isinstance(pair[0], str) or not isinstance(pair[1], str)):
                raise ValueError("Invalid request header collection.")
            name, value = pair
            if (not _REQUEST_HEADER_NAME.fullmatch(name)
                    or name.lower() in _FORBIDDEN_REQUEST_HEADERS
                    or name.lower().startswith("proxy-")
                    or not value.isascii()
                    or any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7f for char in value)):
                raise ValueError("Invalid or restricted request header.")
            request_headers.append((name, value))
        if checked_cookie:
            request_headers.append(("Cookie", checked_cookie))
        if body and not any(name.lower() == "content-type" for name, _ in request_headers):
            request_headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        body_bytes = body.encode("utf-8")
        if body_bytes:
            request_headers.append(("Content-Length", str(len(body_bytes))))
        wire = f"{method} {request_target} HTTP/1.1\r\n"
        wire += "".join(f"{name}: {value}\r\n" for name, value in request_headers) + "\r\n"
        connection_socket.sendall(wire.encode("ascii") + body_bytes)
        response = http.client.HTTPResponse(connection_socket)
        response.begin()
        response_body = response.read(settings.max_response_bytes + 1)
        truncated = len(response_body) > settings.max_response_bytes
        if truncated:
            response_body = response_body[:settings.max_response_bytes]
        response_headers = tuple(
            (name.lower(), value[:2048]) for name, value in response.getheaders()[:100]
        )
        if truncated:
            response_headers += (("x-swarm-body-truncated", "true"),)
        elapsed = round((time.monotonic() - started) * 1000)
        return ScannerObservation(
            url=url, status_code=response.status, duration_ms=elapsed,
            response_bytes=len(response_body), body_sha256=hashlib.sha256(response_body).hexdigest(),
            content_type=response.getheader("Content-Type", "")[:256],
            headers=response_headers, body=response_body,
        )
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Request Editor transport failed: {type(exc).__name__}.") from exc
    finally:
        if response is not None:
            response.close()
        if tls_socket is not None:
            tls_socket.close()
        elif raw_socket is not None:
            raw_socket.close()
