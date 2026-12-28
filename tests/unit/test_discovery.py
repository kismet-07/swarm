import pytest

from swarm.engines.discovery import parse_html_document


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
