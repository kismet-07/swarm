from swarm.engines.discovery import (
    DiscoveryResult,
    EndpointCandidate,
    ParameterCandidate,
    SitemapResult,
    build_discovery_inventory,
)
from swarm.engines.discovery.har import HarEntryCandidate, HarParameterCandidate, HarResult
from swarm.engines.discovery.openapi import (
    OpenAPIParameter,
    OpenAPIOperationCandidate,
    OpenAPIResult,
    OpenAPISecurityRequirement,
    OpenAPISecuritySchemeRequirement,
)


def test_merges_duplicate_absolute_endpoints_and_preserves_provenance() -> None:
    html = DiscoveryResult(
        "https://app.example.test/",
        (
            EndpointCandidate(
                "https://APP.example.test:443/search?q=private&mode=full#top",
                "get",
                "link",
                (ParameterCandidate("q", "query", "url"),),
            ),
        ),
        (),
    )
    javascript = (
        EndpointCandidate(
            "https://app.example.test/search?q=another-secret&mode=other",
            "GET",
            "javascript",
            (ParameterCandidate("page", "query", "url"),),
        ),
    )
    sitemap = SitemapResult(
        "https://app.example.test/sitemap.xml",
        "urlset",
        ("https://app.example.test/search?q=from-sitemap",),
    )

    inventory = build_discovery_inventory(
        html_results=(html,),
        javascript_endpoints=javascript,
        sitemap_results=(sitemap,),
    )

    assert len(inventory.endpoints) == 1
    endpoint = inventory.endpoints[0]
    assert endpoint.method == "GET"
    assert endpoint.url == "https://app.example.test/search?q=&mode="
    assert endpoint.url_kind == "absolute"
    assert endpoint.sources == ("link", "javascript", "sitemap")
    assert [(p.name, p.location) for p in endpoint.parameters] == [
        ("q", "query"),
        ("mode", "query"),
        ("page", "query"),
    ]
    assert "private" not in repr(inventory)
    assert "another-secret" not in repr(inventory)
    assert "from-sitemap" not in repr(inventory)


def test_does_not_merge_distinct_http_methods() -> None:
    html = DiscoveryResult(
        "https://app.example.test/",
        (
            EndpointCandidate("https://app.example.test/items", "GET", "link"),
            EndpointCandidate("https://app.example.test/items", "POST", "form"),
        ),
        (),
    )

    inventory = build_discovery_inventory(html_results=(html,))

    assert [(item.method, item.url) for item in inventory.endpoints] == [
        ("GET", "https://app.example.test/items"),
        ("POST", "https://app.example.test/items"),
    ]


def test_keeps_openapi_path_templates_separate_from_absolute_urls() -> None:
    operation = OpenAPIOperationCandidate(
        path="/users/{userId}",
        method="get",
        operation_id="getUser",
        parameters=(OpenAPIParameter("userId", "path", True, "string"),),
        request_content_types=(),
        servers=("https://api.example.test/v1",),
        security_requirements=(),
    )
    document = OpenAPIResult(
        document_url="https://api.example.test/openapi.json",
        openapi_version="3.1.0",
        title="Example API",
        api_version="1",
        servers=("https://api.example.test",),
        security_schemes=(),
        security_requirements=(),
        operations=(operation,),
    )
    html = DiscoveryResult(
        "https://api.example.test/",
        (EndpointCandidate("https://api.example.test/users/123", "GET", "link"),),
        (),
    )

    inventory = build_discovery_inventory(
        html_results=(html,),
        openapi_results=(document,),
    )

    assert len(inventory.endpoints) == 2
    assert inventory.endpoints[0].url_kind == "absolute"
    template = inventory.endpoints[1]
    assert template.url == "/users/{userId}"
    assert template.url_kind == "path_template"
    assert template.operation_ids == ("getUser",)
    assert template.servers == ("https://api.example.test/v1",)
    assert template.parameters[0].required is True
    assert template.parameters[0].schema_type == "string"


def test_merges_har_metadata_without_retaining_values() -> None:
    har = HarResult(
        "1.2",
        (
            HarEntryCandidate(
                url="https://app.example.test/login?next=",
                method="POST",
                request_header_names=("Content-Type", "Authorization"),
                cookie_names=("session",),
                parameters=(HarParameterCandidate("username", "body"),),
                request_content_type="application/json",
                response_status=302,
                response_content_type="text/html",
            ),
        ),
        0,
    )

    inventory = build_discovery_inventory(har_results=(har,))

    endpoint = inventory.endpoints[0]
    assert endpoint.sources == ("har",)
    assert endpoint.request_header_names == ("Content-Type", "Authorization")
    assert endpoint.cookie_names == ("session",)
    assert endpoint.response_statuses == (302,)
    assert endpoint.request_content_types == ("application/json",)
    assert endpoint.parameters[0].name == "username"


def test_preserves_openapi_security_alternatives_as_or_groups() -> None:
    operation = OpenAPIOperationCandidate(
        path="/secure",
        method="get",
        operation_id=None,
        parameters=(),
        request_content_types=(),
        servers=(),
        security_requirements=(
            OpenAPISecurityRequirement(
                (OpenAPISecuritySchemeRequirement("apiKey", ()),)
            ),
            OpenAPISecurityRequirement(
                (OpenAPISecuritySchemeRequirement("oauth", ("read",)),)
            ),
        ),
    )
    document = OpenAPIResult(
        "https://api.example.test/openapi.json",
        "3.0.3",
        "API",
        "1",
        ("https://api.example.test",),
        (),
        (),
        (operation,),
    )

    inventory = build_discovery_inventory(openapi_results=(document,))

    assert inventory.endpoints[0].security_alternatives == (
        ("apiKey",),
        ("oauth",),
    )


def test_rejects_unsafe_absolute_urls_and_counts_skipped_candidates() -> None:
    html = DiscoveryResult(
        "https://app.example.test/",
        (
            EndpointCandidate("javascript:alert(1)", "GET", "link"),
            EndpointCandidate("https://user:pass@app.example.test/", "GET", "link"),
            EndpointCandidate("https://app.example.test:99999/", "GET", "link"),
            EndpointCandidate("https://app.example.test/good", "GET", "link"),
        ),
        (),
    )

    inventory = build_discovery_inventory(html_results=(html,))

    assert len(inventory.endpoints) == 1
    assert inventory.endpoints[0].url == "https://app.example.test/good"
    assert inventory.skipped_candidates == 3


def test_invalid_openapi_path_templates_are_skipped() -> None:
    operation = OpenAPIOperationCandidate(
        path="//evil.example/path",
        method="get",
        operation_id=None,
        parameters=(),
        request_content_types=(),
        servers=(),
        security_requirements=(),
    )
    document = OpenAPIResult(
        "https://api.example.test/openapi.json",
        "3.0.3",
        "API",
        "1",
        (),
        (),
        (),
        (operation,),
    )

    inventory = build_discovery_inventory(openapi_results=(document,))

    assert inventory.endpoints == ()
    assert inventory.skipped_candidates == 1


def test_merges_parameter_metadata_without_duplicate_names() -> None:
    html = DiscoveryResult(
        "https://app.example.test/",
        (
            EndpointCandidate(
                "https://app.example.test/users?id=1",
                "GET",
                "link",
                (ParameterCandidate("id", "query", "url"),),
            ),
        ),
        (),
    )
    operation = OpenAPIOperationCandidate(
        path="/users",
        method="get",
        operation_id="listUsers",
        parameters=(OpenAPIParameter("id", "query", False, "integer"),),
        request_content_types=(),
        servers=("https://app.example.test",),
        security_requirements=(),
    )
    document = OpenAPIResult(
        "https://app.example.test/openapi.json",
        "3.1.0",
        "API",
        "1",
        (),
        (),
        (),
        (operation,),
    )

    inventory = build_discovery_inventory(
        html_results=(html,),
        openapi_results=(document,),
    )

    assert len(inventory.endpoints) == 2
    assert inventory.endpoints[0].parameters == (
        inventory.endpoints[0].parameters[0],
    )
    assert inventory.endpoints[0].parameters[0].name == "id"
    assert inventory.endpoints[1].parameters[0].schema_type == "integer"


def test_empty_inputs_produce_empty_inventory() -> None:
    inventory = build_discovery_inventory()

    assert inventory.endpoints == ()
    assert inventory.skipped_candidates == 0
