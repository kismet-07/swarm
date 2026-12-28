from __future__ import annotations

import json

import pytest

from swarm.engines.discovery.openapi import (
    OpenAPIOperationCandidate,
    parse_openapi_document,
)


DOCUMENT_URL = "https://api.example.test/spec/openapi.yaml"


def test_imports_openapi_30_json_with_parameters_body_and_security() -> None:
    source = json.dumps({
        "openapi": "3.0.3",
        "info": {"title": "Inventory API", "version": "2.4"},
        "servers": [{"url": "https://api.example.test/v1"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/items/{itemId}": {
                "parameters": [
                    {"name": "itemId", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                ],
                "get": {
                    "operationId": "getItem",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "format": "int32"}},
                        {"name": "X-Trace", "in": "header", "schema": {"type": "string"}},
                        {"name": "session", "in": "cookie", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "OK"}},
                },
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"type": "object"}},
                            "application/xml": {"schema": {"type": "string"}},
                        },
                    },
                    "security": [],
                    "responses": {"204": {"description": "Updated"}},
                },
            }
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            }
        },
    })

    result = parse_openapi_document(source, DOCUMENT_URL)

    assert result.openapi_version == "3.0.3"
    assert result.title == "Inventory API"
    assert result.api_version == "2.4"
    assert result.servers == ("https://api.example.test/v1",)
    assert result.security_schemes[0].name == "bearerAuth"
    assert result.security_requirements[0].schemes[0].scheme_name == "bearerAuth"
    assert len(result.operations) == 2

    get_op, post_op = result.operations
    assert isinstance(get_op, OpenAPIOperationCandidate)
    assert (get_op.path, get_op.method, get_op.operation_id) == (
        "/items/{itemId}", "GET", "getItem"
    )
    assert {(p.name, p.location) for p in get_op.parameters} == {
        ("itemId", "path"), ("limit", "query"), ("X-Trace", "header"), ("session", "cookie")
    }
    limit = next(p for p in get_op.parameters if p.name == "limit")
    assert limit.schema_type == "integer"
    assert post_op.request_content_types == ("application/json", "application/xml")
    assert post_op.security_requirements == ()


def test_imports_openapi_31_yaml_and_preserves_server_templates() -> None:
    source = """
openapi: 3.1.0
info:
  title: Regional API
  version: "1"
servers:
  - url: https://{region}.example.test/{basePath}
    variables:
      region:
        default: eu
      basePath:
        default: v2
paths:
  /health:
    get:
      operationId: health
      responses:
        "200":
          description: OK
"""
    result = parse_openapi_document(source, DOCUMENT_URL, format="yaml")

    assert result.openapi_version == "3.1.0"
    assert result.servers == ("https://{region}.example.test/{basePath}",)
    assert result.operations[0].path == "/health"
    assert result.operations[0].servers == result.servers


def test_operation_servers_override_path_and_root_servers() -> None:
    source = {
        "openapi": "3.1.1",
        "info": {"title": "Server precedence", "version": "1"},
        "servers": [{"url": "https://root.example.test"}],
        "paths": {
            "/path": {
                "servers": [{"url": "https://path.example.test"}],
                "get": {
                    "servers": [{"url": "https://operation.example.test"}],
                    "responses": {"200": {"description": "OK"}},
                },
                "post": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)

    assert result.operations[0].servers == ("https://operation.example.test",)
    assert result.operations[1].servers == ("https://path.example.test",)


def test_relative_server_is_preserved_as_untrusted_metadata() -> None:
    source = {
        "openapi": "3.0.0",
        "info": {"title": "Relative", "version": "1"},
        "servers": [{"url": "/gateway/v1"}],
        "paths": {"/status": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)
    assert result.servers == ("/gateway/v1",)


def test_default_server_is_root_when_servers_are_absent() -> None:
    source = {
        "openapi": "3.0.0",
        "info": {"title": "Default", "version": "1"},
        "paths": {"/status": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)
    assert result.servers == ("/",)
    assert result.operations[0].servers == ("/",)


def test_importer_does_not_resolve_remote_or_local_refs() -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "References", "version": "1"},
        "servers": [{"url": "https://outside.example.test"}],
        "paths": {
            "/safe": {
                "parameters": [{"$ref": "https://attacker.example.test/parameters.json"}],
                "get": {
                    "parameters": [{"$ref": "#/components/parameters/Local"}],
                    "responses": {"200": {"description": "OK"}},
                },
            }
        },
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)

    assert result.operations[0].parameters == ()
    assert result.operations[0].path == "/safe"
    assert result.servers == ("https://outside.example.test",)


def test_security_schemes_and_oauth_flow_names_are_metadata_only() -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "Auth", "version": "1"},
        "components": {
            "securitySchemes": {
                "apiKey": {"type": "apiKey", "in": "query", "name": "key"},
                "oauth": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://auth.example.test/token", "scopes": {}}}},
                "oidc": {"type": "openIdConnect", "openIdConnectUrl": "https://auth.example.test/.well-known/openid-configuration"},
            }
        },
        "security": [{"apiKey": [], "oauth": ["read:items"]}, {"oidc": []}, {}],
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)

    schemes = {item.name: item for item in result.security_schemes}
    assert schemes["apiKey"].location == "query"
    assert schemes["oauth"].oauth_flows == ("clientCredentials",)
    assert schemes["oidc"].open_id_connect_url == "https://auth.example.test/.well-known/openid-configuration"
    assert result.security_requirements[0].schemes[1].scopes == ("read:items",)
    assert len(result.security_requirements) == 3
    assert result.security_requirements[1].schemes[0].scheme_name == "oidc"
    assert result.security_requirements[2].schemes == ()


@pytest.mark.parametrize("format_name,source", [
    ("json", '{"openapi":"3.0.0","openapi":"3.1.0","info":{"title":"x","version":"1"},"paths":{}}'),
    ("yaml", "openapi: 3.1.0\ninfo:\n  title: First\n  title: Second\n  version: '1'\npaths: {}"),
])
def test_rejects_duplicate_object_keys(format_name: str, source: str) -> None:
    with pytest.raises(ValueError, match="duplicate"):
        parse_openapi_document(source, DOCUMENT_URL, format=format_name)


def test_rejects_yaml_aliases_and_unsafe_python_tags() -> None:
    alias_source = """
openapi: 3.1.0
info: &info
  title: Aliased
  version: "1"
paths: {}
other: *info
"""
    unsafe_source = """
!!python/object/apply:os.system ["echo unsafe"]
"""
    with pytest.raises(ValueError, match="aliases"):
        parse_openapi_document(alias_source, DOCUMENT_URL, format="yaml")
    with pytest.raises(ValueError, match="YAML"):
        parse_openapi_document(unsafe_source, DOCUMENT_URL, format="yaml")


def test_rejects_multiple_yaml_documents() -> None:
    source = """
openapi: 3.1.0
info: {title: One, version: "1"}
paths: {}
---
openapi: 3.1.0
info: {title: Two, version: "2"}
paths: {}
"""
    with pytest.raises(ValueError, match="YAML"):
        parse_openapi_document(source, DOCUMENT_URL, format="yaml")


@pytest.mark.parametrize("version", ["2.0", "3.2.0", "4.0.0", "3.1"])
def test_rejects_unsupported_openapi_versions(version: str) -> None:
    source = {"openapi": version, "info": {"title": "Bad", "version": "1"}, "paths": {}}
    with pytest.raises(ValueError, match="only OpenAPI 3.0.x and 3.1.x"):
        parse_openapi_document(json.dumps(source), DOCUMENT_URL)


@pytest.mark.parametrize("server", [
    "javascript:alert(1)",
    "https://user:password@example.test",
    "https://example.test/path?query=1",
    "https://example.test/path#fragment",
    "https://{bad-name}.example.test",
    "https://example.test:99999",
])
def test_rejects_unsafe_or_malformed_server_urls(server: str) -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "Bad server", "version": "1"},
        "servers": [{"url": server}],
        "paths": {},
    }
    with pytest.raises(ValueError, match="server URL"):
        parse_openapi_document(json.dumps(source), DOCUMENT_URL)


@pytest.mark.parametrize("path", ["//evil.example.test/x", "/../admin", "/safe/../admin", "/bad?query=1", "/bad#fragment"])
def test_rejects_unsafe_path_keys(path: str) -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "Bad path", "version": "1"},
        "paths": {path: {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    with pytest.raises(ValueError, match="path"):
        parse_openapi_document(json.dumps(source), DOCUMENT_URL)


def test_ignores_extension_and_non_http_method_path_item_fields() -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "Extensions", "version": "1"},
        "paths": {
            "/health": {
                "x-internal": {"anything": True},
                "parameters": [],
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)
    assert [(item.path, item.method) for item in result.operations] == [("/health", "GET")]


def test_rejects_invalid_document_url_and_non_string_source() -> None:
    valid = '{"openapi":"3.1.0","info":{"title":"x","version":"1"},"paths":{}}'
    with pytest.raises(ValueError, match="document_url"):
        parse_openapi_document(valid, "file:///etc/passwd")
    with pytest.raises(TypeError, match="source must be a string"):
        parse_openapi_document(None, DOCUMENT_URL)  # type: ignore[arg-type]


def test_rejects_oversized_document_and_invalid_format() -> None:
    with pytest.raises(ValueError, match="parsing limit"):
        parse_openapi_document(" " * (2 * 1024 * 1024 + 1), DOCUMENT_URL)
    with pytest.raises(ValueError, match="format must be"):
        parse_openapi_document("{}", DOCUMENT_URL, format="xml")


def test_rejects_missing_required_info_and_invalid_paths_shape() -> None:
    missing_info = {"openapi": "3.1.0", "info": {"title": "No version"}, "paths": {}}
    bad_paths = {"openapi": "3.1.0", "info": {"title": "Bad", "version": "1"}, "paths": []}
    with pytest.raises(ValueError, match="info.version"):
        parse_openapi_document(json.dumps(missing_info), DOCUMENT_URL)
    with pytest.raises(ValueError, match="paths must be an object"):
        parse_openapi_document(json.dumps(bad_paths), DOCUMENT_URL)


def test_caps_path_count_and_operation_count() -> None:
    too_many_paths = {
        "openapi": "3.1.0",
        "info": {"title": "Too many", "version": "1"},
        "paths": {f"/p{i}": {} for i in range(5_001)},
    }
    with pytest.raises(ValueError, match="path limit"):
        parse_openapi_document(json.dumps(too_many_paths), DOCUMENT_URL)

    too_many_operations = {
        "openapi": "3.1.0",
        "info": {"title": "Too many operations", "version": "1"},
        "paths": {f"/p{i}": {
            "get": {"responses": {}},
            "post": {"responses": {}},
            "delete": {"responses": {}},
        } for i in range(5_000)},
    }
    with pytest.raises(ValueError, match="operation limit"):
        parse_openapi_document(json.dumps(too_many_operations), DOCUMENT_URL)


def test_caps_parameter_and_media_type_counts() -> None:
    too_many_parameters = {
        "openapi": "3.1.0",
        "info": {"title": "Parameters", "version": "1"},
        "paths": {"/p": {"get": {"parameters": [
            {"name": f"p{i}", "in": "query"} for i in range(1_001)
        ], "responses": {}}}},
    }
    too_many_media_types = {
        "openapi": "3.1.0",
        "info": {"title": "Media", "version": "1"},
        "paths": {"/p": {"post": {"requestBody": {"content": {
            f"application/x-{i}": {} for i in range(101)
        }}, "responses": {}}}},
    }
    with pytest.raises(ValueError, match="parameters"):
        parse_openapi_document(json.dumps(too_many_parameters), DOCUMENT_URL)
    with pytest.raises(ValueError, match="media type limit"):
        parse_openapi_document(json.dumps(too_many_media_types), DOCUMENT_URL)


def test_parameter_override_and_ref_handling_are_deterministic() -> None:
    source = {
        "openapi": "3.1.0",
        "info": {"title": "Parameter precedence", "version": "1"},
        "paths": {
            "/p/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                ],
                "get": {
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "boolean"}},
                        {"$ref": "#/components/parameters/NotResolved"},
                    ],
                    "responses": {},
                },
            }
        },
    }
    result = parse_openapi_document(json.dumps(source), DOCUMENT_URL)
    parameters = {(item.name, item.location): item for item in result.operations[0].parameters}
    assert parameters[("id", "path")].required is True
    assert parameters[("q", "query")].schema_type == "boolean"



def test_rejects_non_standard_json_constants() -> None:
    source = '{"openapi":"3.1.0","info":{"title":"Bad","version":"1"},"paths":{},"x-extra":NaN}'
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        parse_openapi_document(source, DOCUMENT_URL)
