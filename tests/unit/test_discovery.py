import pytest

from swarm.engines.discovery import parse_html_document, parse_javascript_endpoints


def test_extracts_and_deduplicates_relative_and_absolute_links() -> None:
    result = parse_html_document(
        """
        <a href="/account?id=7&amp;mode=full">Account</a>
        <a href="/account?id=7&amp;mode=full">Duplicate</a>
        <area href="https://other.example/catalog">Catalog</area>
        <a href="#section">Section</a>
        """,
        "https://app.example.test/home",
    )

    assert [item.url for item in result.links] == [
        "https://app.example.test/account?id=7&mode=full",
        "https://other.example/catalog",
        "https://app.example.test/home",
    ]
    assert [parameter.name for parameter in result.links[0].parameters] == ["id", "mode"]
    assert all(item.method == "GET" and item.source == "link" for item in result.links)


def test_first_valid_base_href_resolves_links() -> None:
    result = parse_html_document(
        """
        <base href="/portal/">
        <base href="https://ignored.example/">
        <a href="users">Users</a>
        """,
        "https://app.example.test/index.html",
    )

    assert result.links[0].url == "https://app.example.test/portal/users"


def test_extracts_get_and_post_forms_without_retaining_field_values() -> None:
    result = parse_html_document(
        """
        <form action="/search?lang=en" method="get">
          <input name="q" value="private search">
          <select name="category"><option>books</option></select>
          <input name="ignored" disabled>
          <input value="unnamed">
          <input name="submit" type="submit" value="Go">
        </form>
        <form action="/session" method="post">
          <input name="username" value="alice">
          <input name="password" type="password" value="secret">
          <textarea name="comment">private text</textarea>
        </form>
        """,
        "https://app.example.test/",
    )

    get_form, post_form = result.forms
    assert (get_form.url, get_form.method) == ("https://app.example.test/search?lang=en", "GET")
    assert [(p.name, p.location, p.input_type) for p in get_form.parameters] == [
        ("lang", "query", "url"),
        ("q", "query", "text"),
        ("category", "query", "select"),
    ]
    assert (post_form.url, post_form.method) == ("https://app.example.test/session", "POST")
    assert [(p.name, p.location, p.input_type) for p in post_form.parameters] == [
        ("username", "body", "text"),
        ("password", "body", "password"),
        ("comment", "body", "textarea"),
    ]
    assert "secret" not in repr(result)
    assert "private search" not in repr(result)
    assert "private text" not in repr(result)


def test_empty_form_action_uses_document_url_and_invalid_method_defaults_to_get() -> None:
    result = parse_html_document(
        '<form method="trace"><input name="x"></form>',
        "https://app.example.test/path?existing=1#fragment",
    )

    assert result.forms[0].url == "https://app.example.test/path?existing=1"
    assert result.forms[0].method == "GET"


def test_dialog_forms_and_unsafe_url_schemes_are_ignored() -> None:
    result = parse_html_document(
        """
        <a href="javascript:alert(1)">script</a>
        <a href="data:text/html,hello">data</a>
        <a href="mailto:test@example.test">mail</a>
        <a href="//user:pass@app.example.test/private">userinfo</a>
        <a href="https://app.example.test:99999/">bad port</a>
        <form method="dialog"><input name="not_sent"></form>
        """,
        "https://app.example.test/",
    )

    assert result.links == ()
    assert result.forms == ()


def test_invalid_base_href_is_ignored() -> None:
    result = parse_html_document(
        '<base href="javascript:alert(1)"><a href="next">Next</a>',
        "https://app.example.test/root/",
    )

    assert result.links[0].url == "https://app.example.test/root/next"


def test_ipv6_document_and_link_urls_are_normalized() -> None:
    result = parse_html_document(
        '<a href="https://[2001:db8::2]:8443/api">API</a>',
        "https://[2001:db8::1]/",
    )

    assert result.document_url == "https://[2001:db8::1]/"
    assert result.links[0].url == "https://[2001:db8::2]:8443/api"


@pytest.mark.parametrize(
    "document_url",
    [
        "ftp://app.example.test/",
        "https://user:pass@app.example.test/",
        "https://app.example.test:99999/",
        "https://app.example.test\\\\path",
    ],
)
def test_rejects_invalid_document_urls(document_url: str) -> None:
    with pytest.raises(ValueError, match="valid absolute HTTP"):
        parse_html_document("<p>test</p>", document_url)


def test_rejects_oversized_html_input() -> None:
    with pytest.raises(ValueError, match="parsing limit"):
        parse_html_document("x" * (2 * 1024 * 1024 + 1), "https://app.example.test/")



def test_finalizes_form_when_document_ends_without_closing_tag() -> None:
    result = parse_html_document(
        '<form action="/submit" method="post"><input name="payload">',
        "https://app.example.test/",
    )

    assert len(result.forms) == 1
    assert result.forms[0].url == "https://app.example.test/submit"
    assert result.forms[0].method == "POST"
    assert [parameter.name for parameter in result.forms[0].parameters] == ["payload"]



def test_extracts_fetch_axios_and_xhr_endpoints() -> None:
    source = """
      fetch('/api/profile?id=4');
      axios.get('/api/items');
      axios.post('https://api.example.test/v2/orders');
      const request = new XMLHttpRequest();
      request.open('PATCH', '/api/profile/4');
    """

    results = parse_javascript_endpoints(
        source, "https://app.example.test/assets/app.js"
    )

    assert [(item.method, item.url) for item in results] == [
        ("GET", "https://app.example.test/api/profile?id=4"),
        ("GET", "https://app.example.test/api/items"),
        ("POST", "https://api.example.test/v2/orders"),
        ("PATCH", "https://app.example.test/api/profile/4"),
    ]
    assert all(item.source == "javascript" for item in results)
    assert [p.name for p in results[0].parameters] == ["id"]


def test_fetch_static_options_method_is_preserved() -> None:
    results = parse_javascript_endpoints(
        "fetch('/api/update', { method: 'POST', body: payload });",
        "https://app.example.test/app.js",
    )

    assert len(results) == 1
    assert results[0].method == "POST"
    assert results[0].url == "https://app.example.test/api/update"


def test_javascript_endpoint_candidates_are_deduplicated_by_method_and_url() -> None:
    results = parse_javascript_endpoints(
        """
        fetch('/api/items');
        fetch('/api/items');
        axios.get('/api/items');
        axios.delete('/api/items');
        """,
        "https://app.example.test/app.js",
    )

    assert [(item.method, item.url) for item in results] == [
        ("GET", "https://app.example.test/api/items"),
        ("DELETE", "https://app.example.test/api/items"),
    ]


def test_dynamic_expressions_and_template_literals_are_ignored() -> None:
    results = parse_javascript_endpoints(
        """
        fetch(endpointVariable);
        fetch(`/api/users/${userId}`);
        axios.get(buildEndpoint());
        request.open(methodName, endpointName);
        """,
        "https://app.example.test/app.js",
    )

    assert results == ()


def test_unsafe_javascript_endpoint_schemes_are_ignored() -> None:
    results = parse_javascript_endpoints(
        """
        fetch('javascript:alert(1)');
        axios.get('file:///etc/passwd');
        fetch('//user:pass@app.example.test/private');
        axios.post('https://app.example.test:99999/');
        """,
        "https://app.example.test/app.js",
    )

    assert results == ()


def test_javascript_parser_rejects_invalid_script_url() -> None:
    with pytest.raises(ValueError, match="valid absolute HTTP"):
        parse_javascript_endpoints("fetch('/api')", "file:///tmp/app.js")


def test_javascript_parser_rejects_oversized_source() -> None:
    with pytest.raises(ValueError, match="parsing limit"):
        parse_javascript_endpoints(
            "x" * (2 * 1024 * 1024 + 1), "https://app.example.test/app.js"
        )


def test_javascript_parser_rejects_non_string_source() -> None:
    with pytest.raises(TypeError, match="source must be a string"):
        parse_javascript_endpoints(None, "https://app.example.test/app.js")



def test_javascript_endpoint_results_preserve_source_order() -> None:
    results = parse_javascript_endpoints(
        """
        axios.post('/first');
        fetch('/second');
        request.open('DELETE', '/third');
        """,
        "https://app.example.test/app.js",
    )

    assert [item.url for item in results] == [
        "https://app.example.test/first",
        "https://app.example.test/second",
        "https://app.example.test/third",
    ]


def test_javascript_parser_caps_endpoint_candidates() -> None:
    source = "\\n".join(f"fetch('/api/item/{index}');" for index in range(2005))
    results = parse_javascript_endpoints(source, "https://app.example.test/app.js")

    assert len(results) == 2000
    assert results[0].url.endswith("/api/item/0")
    assert results[-1].url.endswith("/api/item/1999")
