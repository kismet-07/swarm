"""Offline, privacy-conscious parser for HTTP Archive (HAR) 1.2 files.

The parser never performs network requests and never retains header, cookie,
query-string, or request-body values. URLs are returned with query values
blanked. Path segments are preserved and may themselves contain identifiers;
callers must treat every imported candidate as untrusted metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_MAX_HAR_BYTES = 10 * 1024 * 1024
_MAX_HAR_ENTRIES = 5_000
_MAX_JSON_NODES = 100_000
_MAX_JSON_DEPTH = 64
_MAX_URL_CHARS = 8_192
_MAX_METHOD_CHARS = 32
_MAX_HEADER_NAMES = 200
_MAX_PARAMETER_NAMES = 256
_MAX_NAME_CHARS = 256
_HTTP_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


@dataclass(frozen=True, slots=True)
class HarParameterCandidate:
    """A parameter name only; parameter values are never retained."""

    name: str
    location: str


@dataclass(frozen=True, slots=True)
class HarEntryCandidate:
    """A sanitized request/response summary from one HAR entry."""

    url: str
    method: str
    request_header_names: tuple[str, ...]
    cookie_names: tuple[str, ...]
    parameters: tuple[HarParameterCandidate, ...]
    request_content_type: str | None
    response_status: int | None
    response_content_type: str | None


@dataclass(frozen=True, slots=True)
class HarResult:
    """Immutable offline HAR import result."""

    har_version: str
    entries: tuple[HarEntryCandidate, ...]
    skipped_entries: int


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant is not permitted: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _check_json_bounds(value: object) -> None:
    count = 0
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        count += 1
        if count > _MAX_JSON_NODES:
            raise ValueError("HAR document exceeds the JSON node limit")
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("HAR document exceeds the maximum JSON nesting depth")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _bounded_name(value: object, context: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_NAME_CHARS:
        raise ValueError(f"{context} must be a non-empty string of at most {_MAX_NAME_CHARS} characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{context} must contain valid Unicode text") from exc
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{context} contains control characters")
    return value


def _sanitize_url(raw_url: object) -> tuple[str, tuple[HarParameterCandidate, ...]] | None:
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > _MAX_URL_CHARS:
        return None
    if any(ord(char) < 0x20 or char.isspace() for char in raw_url) or "\\" in raw_url:
        return None
    try:
        raw_url.encode("utf-8")
        parts = urlsplit(raw_url)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        if "%" in parts.hostname:
            return None
        port = parts.port
        host = parts.hostname.encode("idna").decode("ascii").lower()
        if not host:
            return None
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        query_pairs = parse_qsl(
            parts.query,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=_MAX_PARAMETER_NAMES,
        )
    except (UnicodeError, ValueError):
        return None

    parameters: list[HarParameterCandidate] = []
    seen: set[str] = set()
    for name, _value in query_pairs:
        if not name:
            continue
        if len(name) > _MAX_NAME_CHARS or any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
            return None
        if name not in seen:
            seen.add(name)
            parameters.append(HarParameterCandidate(name, "query"))

    # Preserve query parameter names while removing every captured value.
    sanitized_query = urlencode([(name, "") for name, _value in query_pairs])
    sanitized = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", sanitized_query, ""))
    return sanitized, tuple(parameters)


def _name_list(value: object, context: str, *, maximum: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{context} must be a list of at most {maximum} entries")
    names: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError(f"{context} entries must be objects")
        name = _bounded_name(item.get("name"), f"{context} name")
        if name not in seen:
            seen.add(name)
            names.append(name)
    return tuple(names)


def _content_type(value: object, context: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError(f"{context} must be a string of at most 256 characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{context} must contain valid Unicode text") from exc
    if any(ord(char) < 0x20 and char != "\t" for char in value):
        raise ValueError(f"{context} contains control characters")
    return value or None


def _parse_entry(raw_entry: object) -> HarEntryCandidate | None:
    if not isinstance(raw_entry, dict):
        raise ValueError("HAR entries must be objects")
    request = raw_entry.get("request")
    if not isinstance(request, dict):
        raise ValueError("HAR entry request must be an object")

    sanitized = _sanitize_url(request.get("url"))
    if sanitized is None:
        return None
    url, url_parameters = sanitized

    method = request.get("method")
    if (not isinstance(method, str) or not method or len(method) > _MAX_METHOD_CHARS
            or not _HTTP_TOKEN.fullmatch(method)):
        return None
    method = method.upper()

    request_headers = _name_list(
        request.get("headers"), "request headers", maximum=_MAX_HEADER_NAMES
    )
    cookie_names = _name_list(
        request.get("cookies"), "request cookies", maximum=_MAX_HEADER_NAMES
    )

    parameters: list[HarParameterCandidate] = list(url_parameters)
    seen_parameters = {(item.name, item.location) for item in parameters}

    query_items = request.get("queryString")
    if query_items is not None:
        if not isinstance(query_items, list) or len(query_items) > _MAX_PARAMETER_NAMES:
            raise ValueError("HAR queryString must be a bounded list")
        for item in query_items:
            if not isinstance(item, dict):
                raise ValueError("HAR queryString entries must be objects")
            name = _bounded_name(item.get("name"), "query parameter name")
            key = (name, "query")
            if key not in seen_parameters:
                seen_parameters.add(key)
                parameters.append(HarParameterCandidate(name, "query"))

    post_data = request.get("postData")
    request_content_type: str | None = None
    if post_data is not None:
        if not isinstance(post_data, dict):
            raise ValueError("HAR postData must be an object")
        request_content_type = _content_type(post_data.get("mimeType"), "request content type")
        body_items = post_data.get("params")
        if body_items is not None:
            if not isinstance(body_items, list) or len(body_items) > _MAX_PARAMETER_NAMES:
                raise ValueError("HAR postData params must be a bounded list")
            for item in body_items:
                if not isinstance(item, dict):
                    raise ValueError("HAR postData params entries must be objects")
                name = _bounded_name(item.get("name"), "body parameter name")
                key = (name, "body")
                if key not in seen_parameters:
                    seen_parameters.add(key)
                    parameters.append(HarParameterCandidate(name, "body"))

    if len(parameters) > _MAX_PARAMETER_NAMES * 2:
        raise ValueError("HAR entry contains too many parameter names")

    response = raw_entry.get("response")
    response_status: int | None = None
    response_content_type: str | None = None
    if response is not None:
        if not isinstance(response, dict):
            raise ValueError("HAR response must be an object")
        status = response.get("status")
        if status is not None:
            if isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 599:
                raise ValueError("HAR response status must be an integer from 0 to 599")
            response_status = status
        content = response.get("content")
        if content is not None:
            if not isinstance(content, dict):
                raise ValueError("HAR response content must be an object")
            response_content_type = _content_type(
                content.get("mimeType"), "response content type"
            )

    return HarEntryCandidate(
        url=url,
        method=method,
        request_header_names=request_headers,
        cookie_names=cookie_names,
        parameters=tuple(parameters),
        request_content_type=request_content_type,
        response_status=response_status,
        response_content_type=response_content_type,
    )


def parse_har_document(source: str) -> HarResult:
    """Parse a caller-supplied HAR 1.2 JSON document without network access.

    Header, cookie, query, form, and response-body values are never copied
    into the result. Invalid/non-HTTP URL entries are counted as skipped.
    Structural errors fail the import rather than silently dropping data.
    """
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    try:
        source_size = len(source.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("HAR source must contain valid Unicode text") from exc
    if source_size > _MAX_HAR_BYTES:
        raise ValueError(f"HAR source exceeds the {_MAX_HAR_BYTES}-byte parsing limit")

    try:
        parsed = json.loads(
            source,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("source is not valid bounded HAR JSON") from exc
    _check_json_bounds(parsed)

    if not isinstance(parsed, dict):
        raise ValueError("HAR document root must be an object")
    log = parsed.get("log")
    if not isinstance(log, dict):
        raise ValueError("HAR document must contain a log object")
    version = log.get("version")
    if version != "1.2":
        raise ValueError("only HAR version 1.2 is supported")
    raw_entries = log.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError("HAR log entries must be a list")
    if len(raw_entries) > _MAX_HAR_ENTRIES:
        raise ValueError(f"HAR log exceeds the {_MAX_HAR_ENTRIES}-entry limit")

    entries: list[HarEntryCandidate] = []
    skipped = 0
    for raw_entry in raw_entries:
        candidate = _parse_entry(raw_entry)
        if candidate is None:
            skipped += 1
            continue
        entries.append(candidate)

    return HarResult(version, tuple(entries), skipped)
