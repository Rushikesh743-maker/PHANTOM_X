import uuid
import json
import pytest
from shared.enums.common import (
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
    SpecType,
)
from app.models.endpoint import DiscoveredEndpoint
from app.features.application_intelligence.api_discovery.normalization.url_normalizer import (
    UrlNormalizer,
)
from app.features.application_intelligence.api_discovery.normalization.parameter_extractor import (
    ParameterExtractor,
)
from app.features.application_intelligence.api_discovery.schemas.discovery_result import (
    DiscoveredEndpointDraft,
    SpecificationParseResult,
)
from app.features.application_intelligence.api_discovery.parsers.openapi_parser import (
    OpenApiParser,
)
from app.features.application_intelligence.api_discovery.parsers.postman_parser import (
    PostmanParser,
)
from app.features.application_intelligence.api_discovery.parsers.har_adapter import (
    HarAdapter,
)
from app.features.application_intelligence.api_discovery.parser_factory import (
    get_parser,
    parse_specification,
)


# ==============================================================================
# 1. URL & ENDPOINT NORMALIZATION TESTS
# ==============================================================================

def test_normalization_uuid_segment():
    """Verify UUID path segments normalize to {id}."""
    url = "/api/v1/users/550e8400-e29b-41d4-a716-446655440000/profile"
    assert UrlNormalizer.normalize(url) == "/api/v1/users/{id}/profile"


def test_normalization_integer_id_segment():
    """Verify integer ID path segments normalize to {id}."""
    url = "/api/users/123/orders/98765"
    assert UrlNormalizer.normalize(url) == "/api/users/{id}/orders/{id}"


def test_normalization_hash_like_id():
    """Verify hash-like identifiers normalize to {id}."""
    # 12-char hex hash with digits and letters
    assert UrlNormalizer.normalize("/api/orders/abc123def456") == "/api/orders/{id}"
    # 32-char MD5 hex hash
    assert UrlNormalizer.normalize("/api/tokens/5d41402abc4b2a76b9719d911017c592") == "/api/tokens/{id}"


def test_normalization_explicit_path_parameters():
    """Verify explicit OpenAPI and Postman path parameters are preserved."""
    assert UrlNormalizer.normalize("/api/users/{userId}") == "/api/users/{userId}"
    assert UrlNormalizer.normalize("/api/orders/{orderId}/items/{itemId}") == "/api/orders/{orderId}/items/{itemId}"
    # Postman colon param syntax
    assert UrlNormalizer.normalize("/api/users/:userId/roles/:roleId") == "/api/users/{userId}/roles/{roleId}"
    # Postman double-bracket syntax
    assert UrlNormalizer.normalize("/api/orders/{{orderId}}") == "/api/orders/{orderId}"


def test_normalization_query_and_fragment_removal():
    """Verify query strings and fragments are stripped from the endpoint path."""
    assert UrlNormalizer.normalize("/api/products?page=2&limit=50") == "/api/products"
    assert UrlNormalizer.normalize("/api/users/123#profile-section") == "/api/users/{id}"
    assert UrlNormalizer.normalize("https://example.com/api/v1/items?sort=asc#top") == "/api/v1/items"


def test_normalization_slashes_handling():
    """Verify repeated slashes are collapsed and trailing slashes trimmed."""
    assert UrlNormalizer.normalize("//api///users//") == "/api/users"
    assert UrlNormalizer.normalize("api/v1/test/") == "/api/v1/test"
    assert UrlNormalizer.normalize("/") == "/"
    assert UrlNormalizer.normalize("") == "/"


def test_normalization_static_segment_preservation():
    """Verify meaningful static business words are never converted to {id}."""
    assert UrlNormalizer.normalize("/api/v1/users") == "/api/v1/users"
    assert UrlNormalizer.normalize("/health") == "/health"
    assert UrlNormalizer.normalize("/auth/login") == "/auth/login"
    assert UrlNormalizer.normalize("/api/v2/items/summary") == "/api/v2/items/summary"
    assert UrlNormalizer.normalize("/api/orders/search") == "/api/orders/search"


def test_normalization_deterministic_output():
    """Verify the exact same input always yields identical normalized output."""
    path = "/api/v1/organizations/550e8400-e29b-41d4-a716-446655440000/users/42"
    result1 = UrlNormalizer.normalize(path)
    result2 = UrlNormalizer.normalize(path)
    assert result1 == result2 == "/api/v1/organizations/{id}/users/{id}"


def test_normalization_no_legacy_dup_suffix():
    """Verify normal parsing never appends #dup-* suffixes."""
    norm = UrlNormalizer.normalize("/api/v1/users/123")
    assert "#dup" not in norm


# ==============================================================================
# 2. PARAMETER EXTRACTOR TESTS
# ==============================================================================

def test_parameter_extractor_path_and_query():
    """Verify path and query parameter extraction with type inference."""
    path_params = ParameterExtractor.extract_from_path("/users/{userId}/posts/{postId}")
    assert len(path_params) == 2
    assert path_params[0].name == "userId" and path_params[0].location == "path"
    assert path_params[1].name == "postId" and path_params[1].location == "path"

    query_params = ParameterExtractor.extract_from_query_string("?page=1&limit=25&active=true&filter=admin")
    assert len(query_params) == 4
    names = {p.name: p for p in query_params}
    assert names["page"].param_type == "integer"
    assert names["active"].param_type == "boolean"
    assert names["filter"].param_type == "string"


def test_parameter_extractor_sensitive_redaction():
    """Verify sensitive query parameters and headers have values redacted."""
    query_params = ParameterExtractor.extract_from_query_string("?token=secret123&api_key=xyz999&username=alice")
    names = {p.name: p for p in query_params}
    assert names["token"].example == "[REDACTED]"
    assert names["api_key"].example == "[REDACTED]"
    assert names["username"].example == "alice"

    headers = {
        "Authorization": "Bearer super-secret-jwt",
        "X-Api-Key": "secret-key",
        "Content-Type": "application/json",
    }
    header_params = ParameterExtractor.extract_from_headers(headers)
    h_names = {p.name: p for p in header_params}
    assert h_names["Authorization"].example == "[REDACTED]"
    assert h_names["X-Api-Key"].example == "[REDACTED]"
    assert h_names["Content-Type"].example == "application/json"


# ==============================================================================
# 3. OPENAPI PARSER TESTS (Swagger 2.0, OpenAPI 3.0, OpenAPI 3.1)
# ==============================================================================

SWAGGER_2_JSON = json.dumps({
    "swagger": "2.0",
    "info": {"title": "Swagger 2.0 Test API", "version": "1.0.0"},
    "paths": {
        "/api/users": {
            "get": {
                "operationId": "listUsers",
                "summary": "List all users",
                "parameters": [
                    {"name": "page", "in": "query", "type": "integer", "required": False}
                ],
                "responses": {
                    "200": {
                        "description": "User list",
                        "schema": {"type": "array", "items": {"$ref": "#/definitions/User"}}
                    }
                }
            },
            "post": {
                "operationId": "createUser",
                "parameters": [
                    {"name": "body", "in": "body", "required": True, "schema": {"$ref": "#/definitions/User"}}
                ],
                "responses": {
                    "201": {"description": "Created"}
                }
            }
        }
    },
    "definitions": {
        "User": {
            "type": "object",
            "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}
        }
    }
})


OPENAPI_3_JSON = json.dumps({
    "openapi": "3.0.3",
    "info": {"title": "OpenAPI 3.0 Test API", "version": "2.0.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/v1/orders/{orderId}": {
            "get": {
                "summary": "Get order by ID",
                "parameters": [
                    {"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "X-Trace-Id", "in": "header", "schema": {"type": "string"}}
                ],
                "responses": {
                    "200": {
                        "description": "Order details",
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "properties": {"orderId": {"type": "string"}}}
                            }
                        }
                    },
                    "404": {"description": "Not Found"}
                }
            },
            "delete": {
                "summary": "Delete order",
                "security": [],  # Explicit public override
                "responses": {
                    "204": {"description": "Deleted"}
                }
            }
        }
    }
})


OPENAPI_31_YAML = """
openapi: 3.1.0
info:
  title: OpenAPI 3.1 YAML Test
  version: 3.1.0
paths:
  /api/v1/items:
    post:
      summary: Create Item
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
                price:
                  type: number
      responses:
        '201':
          description: Item created
        '400':
          description: Bad request
"""


def test_openapi_swagger_2_json_parsing():
    """Verify Swagger 2.0 JSON parsing with body parameter and schema definition resolution."""
    parser = OpenApiParser()
    res = parser.parse(SWAGGER_2_JSON)

    assert res.spec_type == SpecType.OPENAPI_V2.value
    assert res.title == "Swagger 2.0 Test API"
    assert len(res.endpoints) == 2

    # GET /api/users
    get_ep = next(e for e in res.endpoints if e.method == HttpMethod.GET)
    assert get_ep.original_path == "/api/users"
    assert get_ep.normalized_path == "/api/users"
    assert any(p.name == "page" and p.location == "query" for p in get_ep.parameters)
    assert 200 in get_ep.response_codes
    # Definition resolved
    assert get_ep.response_schema.get("type") == "array"

    # POST /api/users (body parameter -> request_schema)
    post_ep = next(e for e in res.endpoints if e.method == HttpMethod.POST)
    assert post_ep.request_schema.get("type") == "object"
    assert "name" in post_ep.request_schema.get("properties", {})
    assert 201 in post_ep.response_codes


def test_openapi_3_json_security_and_params():
    """Verify OpenAPI 3.0 parsing with path parameters, headers, and security declaration overriding."""
    parser = OpenApiParser()
    res = parser.parse(OPENAPI_3_JSON)

    assert res.spec_type == SpecType.OPENAPI_V3.value
    assert len(res.endpoints) == 2

    # GET operation inherits root security
    get_ep = next(e for e in res.endpoints if e.method == HttpMethod.GET)
    assert get_ep.auth_required is True
    assert get_ep.normalized_path == "/api/v1/orders/{orderId}"
    assert any(p.name == "orderId" and p.location == "path" for p in get_ep.parameters)
    assert any(p.name == "X-Trace-Id" and p.location == "header" for p in get_ep.parameters)
    assert 200 in get_ep.response_codes
    assert 404 in get_ep.response_codes

    # DELETE operation has security: [] overriding root security -> public
    del_ep = next(e for e in res.endpoints if e.method == HttpMethod.DELETE)
    assert del_ep.auth_required is False


def test_openapi_31_yaml_parsing():
    """Verify OpenAPI 3.1 YAML parsing with request body schema."""
    parser = OpenApiParser()
    res = parser.parse(OPENAPI_31_YAML)

    assert res.spec_type == SpecType.OPENAPI_V3.value
    assert len(res.endpoints) == 1
    ep = res.endpoints[0]
    assert ep.method == HttpMethod.POST
    assert ep.normalized_path == "/api/v1/items"
    assert ep.request_schema.get("type") == "object"
    assert "price" in ep.request_schema.get("properties", {})
    assert 201 in ep.response_codes


def test_openapi_circular_and_external_ref_safety():
    """Verify circular references and external URLs are handled safely without infinite loops or outbound calls."""
    doc_with_cycle = {
        "openapi": "3.0.0",
        "info": {"title": "Cycle Test", "version": "1.0"},
        "paths": {
            "/nodes": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/Node"}}
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "child": {"$ref": "#/components/schemas/Node"},
                        "remote": {"$ref": "https://attacker.example.com/malicious.json"}
                    }
                }
            }
        }
    }

    parser = OpenApiParser()
    res = parser.parse(doc_with_cycle)
    assert len(res.endpoints) == 1
    resp_schema = res.endpoints[0].response_schema
    # Verified cycle break and external reference safety
    assert resp_schema["properties"]["child"].get("circular") is True
    assert resp_schema["properties"]["remote"].get("external") is True


def test_openapi_invalid_documents():
    """Verify invalid OpenAPI versions and malformed documents raise descriptive errors."""
    parser = OpenApiParser()

    with pytest.raises(ValueError, match="Unsupported OpenAPI version"):
        parser.parse({"openapi": "1.0.0", "info": {}, "paths": {}})

    with pytest.raises(ValueError, match="not a valid OpenAPI or Swagger"):
        parser.parse({"foo": "bar"})


# ==============================================================================
# 4. POSTMAN COLLECTION PARSER TESTS (v2.0, v2.1, Nested Folders)
# ==============================================================================

POSTMAN_21_COLLECTION = {
    "info": {
        "name": "E-Commerce Collection",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
    },
    "auth": {
        "type": "bearer",
        "bearer": [{"key": "token", "value": "secret-token-123"}]
    },
    "item": [
        {
            "name": "Users Folder",
            "item": [
                {
                    "name": "Get User Details",
                    "request": {
                        "method": "GET",
                        "header": [
                            {"key": "Accept", "value": "application/json"},
                            {"key": "Authorization", "value": "Bearer my-secret-token"}
                        ],
                        "url": {
                            "raw": "{{baseUrl}}/api/v1/users/:userId?verbose=true",
                            "host": ["{{baseUrl}}"],
                            "path": ["api", "v1", "users", ":userId"],
                            "query": [{"key": "verbose", "value": "true"}],
                            "variable": [{"key": "userId", "value": "42"}]
                        }
                    },
                    "response": [
                        {
                            "name": "Success",
                            "code": 200,
                            "body": "{\"id\": 42, \"name\": \"Alice\"}"
                        }
                    ]
                }
            ]
        },
        {
            "name": "Public Health",
            "request": {
                "method": "GET",
                "auth": {"type": "noauth"},
                "url": "{{baseUrl}}/health"
            }
        }
    ]
}


def test_postman_nested_folders_and_parameters():
    """Verify Postman collection parsing with nested folders, path variables, query, and header extraction."""
    parser = PostmanParser()
    res = parser.parse(POSTMAN_21_COLLECTION)

    assert res.spec_type == SpecType.POSTMAN.value
    assert res.title == "E-Commerce Collection"
    assert len(res.endpoints) == 2

    user_ep = next(e for e in res.endpoints if "/users" in e.original_path)
    assert user_ep.method == HttpMethod.GET
    assert user_ep.normalized_path == "/api/v1/users/{userId}"
    assert user_ep.auth_required is True
    assert 200 in user_ep.response_codes
    assert user_ep.confidence_score == 0.9

    # Verify parameters
    p_names = {p.name: p for p in user_ep.parameters}
    assert "userId" in p_names and p_names["userId"].location == "path"
    assert "verbose" in p_names and p_names["verbose"].location == "query"
    # Authorization header was sanitized
    assert p_names["Authorization"].example == "[REDACTED]"

    # Metadata holds folder hierarchy
    assert "Users Folder" in user_ep.raw_metadata.get("folder_hierarchy", [])

    # Public endpoint with noauth
    health_ep = next(e for e in res.endpoints if e.original_path == "/health")
    assert health_ep.auth_required is False


def test_postman_secret_redaction():
    """Verify secrets and passwords in Postman body and headers are sanitized."""
    postman_with_secrets = {
        "info": {"name": "Secret Test", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [
            {
                "name": "Login",
                "request": {
                    "method": "POST",
                    "header": [{"key": "X-Api-Key", "value": "secret-12345"}],
                    "body": {
                        "mode": "raw",
                        "raw": "{\"username\": \"bob\", \"password\": \"hunter2\"}"
                    },
                    "url": "https://api.test/auth/login"
                }
            }
        ]
    }

    parser = PostmanParser()
    res = parser.parse(postman_with_secrets)
    ep = res.endpoints[0]

    # Verify header sanitized
    h_param = next(p for p in ep.parameters if p.name == "X-Api-Key")
    assert h_param.example == "[REDACTED]"
    # Schema extracted without raw password literal value
    assert "password" in ep.request_schema.get("properties", {})


def test_postman_invalid_documents():
    """Verify invalid Postman collections raise clear errors."""
    parser = PostmanParser()
    with pytest.raises(ValueError, match="missing 'info'"):
        parser.parse({"not_postman": True})


# ==============================================================================
# 5. HAR ADAPTER TESTS (Using HarTrafficParser)
# ==============================================================================

HAR_SAMPLE = json.dumps({
    "log": {
        "version": "1.2",
        "creator": {"name": "Chrome DevTools", "version": "120.0"},
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.company.com/v1/customers/101?status=active",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer jwt-token-xyz"},
                        {"name": "User-Agent", "value": "Mozilla/5.0"}
                    ]
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": "{\"id\": 101, \"status\": \"active\"}"}
                },
                "time": 45.2
            },
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.company.com/v1/customers/102?status=pending",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer jwt-token-xyz"}
                    ]
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": "{\"id\": 102, \"status\": \"pending\"}"}
                },
                "time": 38.1
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://api.company.com/v1/customers",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {"text": "{\"name\": \"Charlie\"}"}
                },
                "response": {
                    "status": 201,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": "{\"id\": 103}"}
                },
                "time": 82.5
            }
        ]
    }
})


def test_har_adapter_aggregation_and_normalization():
    """Verify HAR traffic entries normalize and aggregate into unified endpoints."""
    adapter = HarAdapter()
    res = adapter.parse(HAR_SAMPLE)

    assert res.spec_type == SpecType.HAR.value
    # Entries /customers/101 and /customers/102 both normalize to /v1/customers/{id}
    # and aggregate into 1 GET endpoint, plus 1 POST /v1/customers -> 2 endpoints total!
    assert len(res.endpoints) == 2

    get_ep = next(e for e in res.endpoints if e.method == HttpMethod.GET)
    assert get_ep.normalized_path == "/v1/customers/{id}"
    assert get_ep.confidence_score == 0.8
    assert get_ep.discovery_source == DiscoverySource.HAR_IMPORT.value
    assert get_ep.auth_required is True
    assert 200 in get_ep.response_codes
    assert get_ep.raw_metadata.get("observed_occurrences") == 2

    post_ep = next(e for e in res.endpoints if e.method == HttpMethod.POST)
    assert post_ep.normalized_path == "/v1/customers"
    assert 201 in post_ep.response_codes


def test_har_adapter_sensitive_redaction():
    """Verify HAR sensitive authorization headers are redacted."""
    adapter = HarAdapter()
    res = adapter.parse(HAR_SAMPLE)
    get_ep = next(e for e in res.endpoints if e.method == HttpMethod.GET)

    auth_param = next(p for p in get_ep.parameters if p.name.lower() == "authorization")
    assert auth_param.example == "[REDACTED]"


def test_har_adapter_invalid_structure():
    """Verify invalid HAR logs raise clear errors."""
    adapter = HarAdapter()
    with pytest.raises(ValueError, match="Invalid HAR structure"):
        adapter.parse({"invalid": "har"})


# ==============================================================================
# 6. PARSER FACTORY & UNIFIED INTEGRATION TESTS
# ==============================================================================

def test_parser_factory_auto_detection():
    """Verify parser factory correctly auto-detects specification formats."""
    # OpenAPI 3
    parser1 = get_parser(content=OPENAPI_3_JSON)
    assert isinstance(parser1, OpenApiParser)

    # Postman
    parser2 = get_parser(content=POSTMAN_21_COLLECTION)
    assert isinstance(parser2, PostmanParser)

    # HAR
    parser3 = get_parser(content=HAR_SAMPLE)
    assert isinstance(parser3, HarAdapter)


def test_parser_factory_explicit_type():
    """Verify parser factory respects explicit spec_type parameter."""
    p_openapi = get_parser(spec_type="OPENAPI_V3")
    assert isinstance(p_openapi, OpenApiParser)

    p_postman = get_parser(spec_type="POSTMAN")
    assert isinstance(p_postman, PostmanParser)

    p_har = get_parser(spec_type="HAR")
    assert isinstance(p_har, HarAdapter)

    with pytest.raises(ValueError, match="Unsupported specification type"):
        get_parser(spec_type="UNSUPPORTED_TYPE")


def test_parse_specification_empty_result_error():
    """Verify parsing an empty specification raises an error rather than silent success."""
    empty_spec = {
        "openapi": "3.0.0",
        "info": {"title": "Empty", "version": "1.0"},
        "paths": {}
    }
    with pytest.raises(ValueError, match="resulted in 0 endpoints"):
        parse_specification(empty_spec)


def test_conversion_to_discovered_endpoint_model():
    """Verify unified DiscoveredEndpointDraft instances convert directly to DiscoveredEndpoint SQLAlchemy models."""
    draft = DiscoveredEndpointDraft(
        method=HttpMethod.POST,
        original_path="/api/v1/orders/{orderId}",
        normalized_path="/api/v1/orders/{orderId}",
        parameters=[ParameterExtractor.extract_from_path("/api/v1/orders/{orderId}")[0]],
        request_schema={"type": "object", "properties": {"qty": {"type": "integer"}}},
        response_schema={"type": "object", "properties": {"id": {"type": "string"}}},
        response_codes=[201, 400],
        auth_required=True,
        risk_level=EndpointRiskLevel.UNASSESSED,
        discovery_source=DiscoverySource.OPENAPI_SPEC.value,
        confidence_score=1.0,
        raw_metadata={"tags": ["orders"]},
    )

    app_id = uuid.uuid4()
    org_id = uuid.uuid4()
    model = draft.to_discovered_endpoint(application_id=app_id, organization_id=org_id)

    assert isinstance(model, DiscoveredEndpoint)
    assert model.application_id == app_id
    assert model.organization_id == org_id
    assert model.path == "/api/v1/orders/{orderId}"
    assert model.normalized_path == "/api/v1/orders/{orderId}"
    assert model.method == HttpMethod.POST
    assert model.auth_required is True
    assert model.discovery_status == DiscoveryStatus.ACTIVE.value
    assert model.confidence_score == 1.0
    assert model.response_codes == [201, 400]
    assert len(model.parameters) == 1
    assert model.parameters[0]["name"] == "orderId"

