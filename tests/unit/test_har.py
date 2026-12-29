import json

import pytest

from swarm.engines.discovery import parse_har_document


def _har(entries: list[dict] | None = None) -> str:
    return json.dumps(
        {
            "log": {
                "version": "1.2",
                "creator": {"name": "browser", "version": "1"},
                "entries": entries or [],
            }
        }
    )


def _entry(
    *,
    url: str = "https://app.example.test/search?q=private&token=secret",
    method: str = "GET",
    request: dict | None = None,
    response: dict | None = None,
) -> dict:
    request_data = {"method": method, "url": url}
    if request:
        request_data.update(request)
    return {
        "startedDateTime": "2026-12-28T00:00:00.000Z",
        "request": request_data,
        "response": response or {
            "status": 200,
            "content": {"mimeType": "text/html", "text": "private response body"},
        },
    }


def test_imports_har_12_and_extracts_sanitized_request_metadata() -> None:
    source = _har([
        _entry(
            method="post",
            request={
                "headers": [
                    {"name": "Authorization", "value": "Bearer top-secret"},
                    {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
                ],
                "cookies": [{"name": "session", "value": "cookie-secret"}],
                "queryString": [{"name": "q", "value": "private"}, {"name": "page", "value": "7"}],
                "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": "password=body-secret",
                    "params": [{"name": "password", "value": "body-secret"}],
                },
            },
            response={
                "status": 201,
                "content": {"mimeType": "application/json", "text": "response-secret"},
            },
        )
    ])

    result = parse_har_document(source)

    assert result.har_version == "1.2"
    assert result.skipped_entries == 0
    assert len(result.entries) == 1
    item = result.entries[0]
    assert item.method == "POST"
    assert item.url == "https://app.example.test/search?q=&token="
    assert item.request_header_names == ("Authorization", "Content-Type")
    assert item.cookie_names == ("session",)
    assert [(p.name, p.location) for p in item.parameters] == [
        ("q", "query"),
        ("token", "query"),
        ("page", "query"),
        ("password", "body"),
    ]
    assert item.request_content_type == "application/x-www-form-urlencoded"
    assert item.response_status == 201
    assert item.response_content_type == "application/json"


def test_import_result_does_not_retain_sensitive_values_or_bodies() -> None:
    source = _har([
        _entry(
            request={
                "headers": [{"name": "Authorization", "value": "Bearer header-secret"}],
                "cookies": [{"name": "sid", "value": "cookie-secret"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": '{"password":"body-secret"}',
                },
            },
            response={
                "status": 200,
                "content": {"mimeType": "application/json", "text": "response-secret"},
            },
        )
    ])

    result = parse_har_document(source)
    rendered = repr(result)

    for secret in ("header-secret", "cookie-secret", "body-secret", "response-secret", "private", "secret"):
        assert secret not in rendered


def test_duplicate_query_names_are_deduplicated_but_values_are_blank() -> None:
    result = parse_har_document(_har([
        _entry(url="https://app.example.test/items?id=1&id=2&empty=")
    ]))

    item = result.entries[0]
    assert item.url == "https://app.example.test/items?id=&id=&empty="
    assert [(p.name, p.location) for p in item.parameters] == [
        ("id", "query"),
        ("empty", "query"),
    ]


@pytest.mark.parametrize(
    "url",
    [
        "ftp://app.example.test/file",
        "https://user:password@app.example.test/private",
        "https://app.example.test:99999/",
        "javascript:alert(1)",
        "https://app.example.test/with whitespace",
    ],
)
def test_non_http_or_ambiguous_urls_are_skipped(url: str) -> None:
    result = parse_har_document(_har([_entry(url=url)]))

    assert result.entries == ()
    assert result.skipped_entries == 1


def test_invalid_http_method_is_skipped() -> None:
    result = parse_har_document(_har([_entry(method="BAD METHOD")]))

    assert result.entries == ()
    assert result.skipped_entries == 1


def test_preserves_duplicate_requests_as_separate_capture_entries() -> None:
    entry = _entry(url="https://app.example.test/")
    result = parse_har_document(_har([entry, entry]))

    assert len(result.entries) == 2
    assert result.entries[0] == result.entries[1]


def test_empty_har_is_valid() -> None:
    result = parse_har_document(_har())

    assert result.har_version == "1.2"
    assert result.entries == ()
    assert result.skipped_entries == 0


def test_rejects_wrong_har_version_and_missing_log_entries() -> None:
    with pytest.raises(ValueError, match="HAR version 1.2"):
        parse_har_document(json.dumps({"log": {"version": "1.1", "entries": []}}))
    with pytest.raises(ValueError, match="log entries"):
        parse_har_document(json.dumps({"log": {"version": "1.2"}}))


def test_rejects_duplicate_json_keys_and_non_standard_constants() -> None:
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        parse_har_document('{"log":{"version":"1.2","entries":[]},"log":{}}')
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        parse_har_document('{"log":{"version":"1.2","entries":[]},"extra":NaN}')


def test_rejects_malformed_json_and_non_object_root() -> None:
    with pytest.raises(ValueError, match="valid bounded HAR JSON"):
        parse_har_document('{"log":')
    with pytest.raises(ValueError, match="root must be an object"):
        parse_har_document("[]")


def test_rejects_non_string_input() -> None:
    with pytest.raises(TypeError, match="source must be a string"):
        parse_har_document(None)


def test_rejects_invalid_entry_structure_instead_of_silently_dropping_it() -> None:
    with pytest.raises(ValueError, match="request must be an object"):
        parse_har_document(_har([{"request": None}]))


def test_rejects_invalid_response_status() -> None:
    with pytest.raises(ValueError, match="response status"):
        parse_har_document(_har([
            _entry(response={"status": True, "content": {}})
        ]))


def test_rejects_oversized_har_input() -> None:
    source = '{"log":{"version":"1.2","entries":[]},"padding":"' + ("x" * (10 * 1024 * 1024)) + '"}'
    with pytest.raises(ValueError, match="parsing limit"):
        parse_har_document(source)


def test_rejects_more_than_5000_entries() -> None:
    source = _har([_entry(url="https://app.example.test/")] * 5001)
    with pytest.raises(ValueError, match="5000-entry limit"):
        parse_har_document(source)


def test_rejects_excessive_json_nesting() -> None:
    nested = "[" * 70 + "0" + "]" * 70
    source = '{"log":{"version":"1.2","entries":[]},"extra":' + nested + "}"
    with pytest.raises(ValueError, match="nesting depth"):
        parse_har_document(source)


def test_rejects_excessive_json_node_count() -> None:
    many_nodes = ",".join("0" for _ in range(100_005))
    source = '{"log":{"version":"1.2","entries":[]},"extra":[' + many_nodes + "]}"
    with pytest.raises(ValueError, match="node limit"):
        parse_har_document(source)


def test_rejects_too_many_query_parameters_in_url() -> None:
    query = "&".join(f"p{index}=value" for index in range(257))
    result = parse_har_document(_har([
        _entry(url=f"https://app.example.test/search?{query}")
    ]))

    assert result.entries == ()
    assert result.skipped_entries == 1



def test_rejects_har_input_over_byte_limit_even_when_character_count_is_lower() -> None:
    padding = "é" * (5 * 1024 * 1024 + 1)
    source = '{"log":{"version":"1.2","entries":[]},"padding":"' + padding + '"}'
    assert len(source) < 10 * 1024 * 1024
    with pytest.raises(ValueError, match="byte parsing limit"):
        parse_har_document(source)
