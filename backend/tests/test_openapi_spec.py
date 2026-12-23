import json

from app.openapi_spec import extract_openapi_operations, parse_api_spec


def test_openapi_refs_servers_parameters_and_request_bodies() -> None:
    document = {
        "openapi": "3.1.0",
        "info": {"title": "Contract API", "version": "2.0"},
        "servers": [
            {
                "url": "/api/{version}",
                "variables": {"version": {"default": "v2"}},
            }
        ],
        "components": {
            "parameters": {
                "UserId": {
                    "name": "id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "integer"},
                }
            },
            "requestBodies": {
                "UserBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/UserInput"}
                        }
                    }
                }
            },
            "schemas": {
                "UserInput": {
                    "allOf": [
                        {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "profile": {"type": "object"},
                            },
                        },
                        {
                            "type": "object",
                            "properties": {"tags": {"type": "array"}},
                        },
                    ]
                }
            },
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/{id}": {
                "parameters": [{"$ref": "#/components/parameters/UserId"}],
                "get": {
                    "operationId": "getUser",
                    "summary": "Read user",
                    "parameters": [
                        {
                            "name": "expand",
                            "in": "query",
                            "schema": {"type": "boolean"},
                        },
                        {
                            "name": "X-Tenant",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "session",
                            "in": "cookie",
                            "schema": {"type": "string"},
                        },
                    ],
                },
                "post": {
                    "operationId": "updateUser",
                    "requestBody": {
                        "$ref": "#/components/requestBodies/UserBody"
                    },
                },
            }
        },
    }

    parsed = extract_openapi_operations(
        json.dumps(document).encode(),
        source_url="https://example.com/docs/openapi.json",
    )

    assert parsed is not None
    assert parsed["format"] == "openapi"
    assert parsed["operation_count"] == 2
    assert parsed["write_operation_count"] == 1
    assert parsed["base_urls"] == ["https://example.com/api/v2"]
    get_operation = next(item for item in parsed["operations"] if item["method"] == "GET")
    post_operation = next(item for item in parsed["operations"] if item["method"] == "POST")
    assert get_operation["operation_id"] == "getUser"
    assert get_operation["parameters"] == [
        {"name": "id", "location": "path", "required": True, "type": "integer"},
        {
            "name": "expand",
            "location": "query",
            "required": False,
            "type": "boolean",
        },
        {
            "name": "X-Tenant",
            "location": "header",
            "required": True,
            "type": "string",
        },
        {
            "name": "session",
            "location": "cookie",
            "required": False,
            "type": "string",
        },
    ]
    assert post_operation["body_fields"] == ["name", "profile", "tags"]
    assert post_operation["security"] == ["bearerAuth"]


def test_swagger_2_body_and_form_fields() -> None:
    document = {
        "swagger": "2.0",
        "info": {"title": "Legacy API", "version": "1.0"},
        "host": "api.example.com:8443",
        "basePath": "/v1",
        "schemes": ["https"],
        "paths": {
            "/login": {
                "post": {
                    "parameters": [
                        {
                            "name": "payload",
                            "in": "body",
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string"},
                                },
                            },
                        },
                        {"name": "remember", "in": "formData", "type": "boolean"},
                    ]
                }
            }
        },
    }

    parsed = extract_openapi_operations(json.dumps(document).encode())

    assert parsed is not None
    assert parsed["format"] == "swagger"
    assert parsed["base_urls"] == ["https://api.example.com:8443/v1"]
    assert parsed["operations"][0]["body_fields"] == ["username", "remember"]


def test_non_openapi_json_is_ignored_and_ref_cycles_are_bounded() -> None:
    assert parse_api_spec(b'{"hello": "world"}') is None

    document = {
        "openapi": "3.0.0",
        "info": {"title": "Cycle", "version": "1.0"},
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {"children": {"type": "array"}},
                }
            }
        },
        "paths": {
            "/nodes": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "items": {"$ref": "#/components/schemas/Node"},
                                }
                            }
                        }
                    }
                }
            }
        },
    }

    parsed = extract_openapi_operations(json.dumps(document).encode())

    assert parsed is not None
    assert parsed["operations"][0]["body_fields"] == ["[]children"]
