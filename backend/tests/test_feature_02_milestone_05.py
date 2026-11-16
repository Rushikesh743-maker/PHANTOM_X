import uuid
import json
import pytest
import jwt
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List
from httpx import AsyncClient
import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.config import settings
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from app.models.scope_safety import ApplicationScopePolicy
from app.models.security_test import SecurityTest, AttackPlan
from app.models.scan import Scan
from app.models.audit import AuditLog
from shared.enums.common import (
    UserRole,
    HttpMethod,
    EndpointRiskLevel,
    DiscoveryStatus,
    DiscoverySource,
    ScanStatus,
    SecurityTestStatus,
)
from app.schemas.scope_safety import ScopeStatus, AuthorizationStatus
from app.services.scope_safety_service import rate_tracker
from app.features.application_intelligence.api_discovery.runtime import (
    concurrency_tracker,
    DiscoveryJobStatus,
)
from app.features.application_intelligence.api_discovery.service import DiscoveryApiService
from tests.conftest import TestingSessionLocal


# ==============================================================================
# HELPERS & FIXTURES
# ==============================================================================

def create_token_for_user(user: User) -> str:
    """Generate signed JWT bearer token for the specified user."""
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "org_id": str(user.organization_id),
        "role": user.role.value if hasattr(user.role, "value") else str(user.role),
        "exp": datetime.now(timezone.utc) + timedelta(hours=2),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def auth_header(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


SAMPLE_OPENAPI_JSON = {
    "openapi": "3.0.0",
    "info": {"title": "Users Service", "version": "1.0.0"},
    "paths": {
        "/api/v1/users": {
            "get": {
                "operationId": "listUsers",
                "responses": {
                    "200": {"description": "OK"}
                }
            },
            "post": {
                "operationId": "createUser",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"name": {"type": "string"}}
                            }
                        }
                    }
                },
                "responses": {
                    "201": {"description": "Created"}
                }
            }
        },
        "/api/v1/users/{userId}": {
            "get": {
                "operationId": "getUser",
                "parameters": [
                    {"name": "userId", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "responses": {
                    "200": {"description": "OK"}
                }
            }
        }
    }
}

SAMPLE_OPENAPI_YAML = """
openapi: "3.0.0"
info:
  title: "Orders API"
  version: "2.1.0"
paths:
  /api/v1/orders:
    get:
      summary: "List orders"
      responses:
        "200":
          description: "Success"
"""

SAMPLE_POSTMAN_JSON = {
    "info": {
        "name": "Products Collection",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
    },
    "item": [
        {
            "name": "Get Products",
            "request": {
                "method": "GET",
                "header": [{"key": "Accept", "value": "application/json"}],
                "url": {
                    "raw": "https://api.authorized.test/api/v1/products",
                    "host": ["api", "authorized", "test"],
                    "path": ["api", "v1", "products"]
                }
            }
        }
    ]
}

SAMPLE_HAR_JSON = {
    "log": {
        "version": "1.2",
        "creator": {"name": "TestCapture", "version": "1.0"},
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.authorized.test/api/v1/catalog",
                    "headers": [{"name": "Accept", "value": "application/json"}]
                },
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "headers": [{"name": "Content-Type", "value": "application/json"}]
                }
            }
        ]
    }
}


def create_mock_network_transport():
    """Mock HTTP transport simulating remote specification and candidate probe endpoints."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/openapi.json":
            return httpx.Response(200, json=SAMPLE_OPENAPI_JSON, headers={"Content-Type": "application/json"})
        elif path == "/api/v1/redirect-spec":
            return httpx.Response(302, headers={"Location": "/api/v1/openapi.json"})
        elif path == "/api/v1/evil-redirect":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        elif path in ("/health", "/api/v1/users", "/api/v1/orders"):
            return httpx.Response(200, json={"status": "ok"}, headers={"Content-Type": "application/json"})
        return httpx.Response(404, json={"error": "Not Found"})

    return httpx.MockTransport(handler)


@pytest.fixture(autouse=True)
def reset_in_memory_state():
    """Reset rate, concurrency, job registry, and mock network configurations."""
    rate_tracker.reset()
    concurrency_tracker.reset()
    DiscoveryApiService._job_registry.clear()
    DiscoveryApiService._default_transport = create_mock_network_transport()
    DiscoveryApiService._default_dns_resolver = lambda host: ["93.184.216.34"]
    yield
    rate_tracker.reset()
    concurrency_tracker.reset()
    DiscoveryApiService._job_registry.clear()
    DiscoveryApiService._default_transport = None
    DiscoveryApiService._default_dns_resolver = None


@pytest.fixture
async def multi_tenant_setup():
    """
    Sets up two independent organizations with users, applications, environments, and policies:
    Org A: Tenant Alpha (Admin, SecEng, Dev, Auditor, App A, Env A, Active Scope Policy)
    Org B: Tenant Beta (Admin, SecEng, App B, Env B)
    """
    async with TestingSessionLocal() as db:
        # 1. Organizations
        org_a = Organization(name="Tenant Alpha Corp", slug="alpha-corp", is_active=True)
        org_b = Organization(name="Tenant Beta Corp", slug="beta-corp", is_active=True)
        db.add_all([org_a, org_b])
        await db.flush()

        # 2. Users for Org A
        admin_a = User(
            organization_id=org_a.id,
            email="admin.a@alpha.local",
            full_name="Admin Alpha",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        sec_a = User(
            organization_id=org_a.id,
            email="sec.a@alpha.local",
            full_name="SecEng Alpha",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        dev_a = User(
            organization_id=org_a.id,
            email="dev.a@alpha.local",
            full_name="Dev Alpha",
            role=UserRole.DEVELOPER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        auditor_a = User(
            organization_id=org_a.id,
            email="auditor.a@alpha.local",
            full_name="Auditor Alpha",
            role=UserRole.AUDITOR,
            is_active=True,
            hashed_password="fakehashedpassword",
        )

        # 3. Users for Org B
        admin_b = User(
            organization_id=org_b.id,
            email="admin.b@beta.local",
            full_name="Admin Beta",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        sec_b = User(
            organization_id=org_b.id,
            email="sec.b@beta.local",
            full_name="SecEng Beta",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )

        db.add_all([admin_a, sec_a, dev_a, auditor_a, admin_b, sec_b])
        await db.flush()

        # 4. Applications
        app_a = Application(
            organization_id=org_a.id,
            name="Alpha Core API",
            target_url="https://api.authorized.test",
            status="ACTIVE",
            profiling_status="PROFILED",
            discovery_ready=True,
            is_archived=False,
        )
        app_b = Application(
            organization_id=org_b.id,
            name="Beta Billing App",
            target_url="https://api.beta.test",
            status="ACTIVE",
            profiling_status="UNPROFILED",
            discovery_ready=False,
            is_archived=False,
        )
        db.add_all([app_a, app_b])
        await db.flush()

        # 5. Environments
        env_a = ApplicationEnvironment(
            application_id=app_a.id,
            name="staging",
            base_url="https://api.authorized.test",
            env_type="staging",
        )
        env_b = ApplicationEnvironment(
            application_id=app_b.id,
            name="production",
            base_url="https://api.beta.test",
            env_type="production",
        )
        db.add_all([env_a, env_b])
        await db.flush()

        # 6. Scope Policy for App A (Active & Authorized)
        policy_a = ApplicationScopePolicy(
            organization_id=org_a.id,
            application_id=app_a.id,
            target_domain="api.authorized.test",
            base_url=app_a.target_url,
            permitted_paths=["/api/v1/*", "/health"],
            excluded_paths=["/api/v1/admin/*", "/logout"],
            scope_status=ScopeStatus.ACTIVE.value,
            authorization_status=AuthorizationStatus.AUTHORIZED.value,
            authorized_by="security-lead@alpha.local",
            authorizer_role="SecurityAdmin",
            valid_from=datetime.now(timezone.utc) - timedelta(days=1),
            valid_until=datetime.now(timezone.utc) + timedelta(days=30),
            rate_limit_rps=50,
            max_concurrency=3,
            allowed_methods=["GET", "HEAD", "OPTIONS"],
            restricted_endpoint_patterns=["*/delete*", "*/purge*"],
            require_synthetic_auth=False,
            allow_destructive=False,
        )
        db.add(policy_a)

        # 7. Pre-existing Discovered Endpoint for App A
        ep_a = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a.id,
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.LOW,
            discovery_source=DiscoverySource.MANUAL.value,
            discovery_status=DiscoveryStatus.ACTIVE.value,
            confidence_score=1.0,
            raw_metadata={},
        )
        db.add(ep_a)

        # 8. Resource Relationship for App A
        rel_a = ResourceRelationship(
            application_id=app_a.id,
            source_resource="users",
            target_resource="orders",
            relationship_type="CONTAINS",
            is_bidirectional=False,
        )
        db.add(rel_a)

        await db.commit()

        # Tokens
        return {
            "org_a": org_a,
            "org_b": org_b,
            "admin_a": admin_a,
            "sec_a": sec_a,
            "dev_a": dev_a,
            "auditor_a": auditor_a,
            "admin_b": admin_b,
            "sec_b": sec_b,
            "app_a": app_a,
            "app_b": app_b,
            "env_a": env_a,
            "env_b": env_b,
            "ep_a": ep_a,
            "rel_a": rel_a,
            "policy_a": policy_a,
            "headers_admin_a": auth_header(create_token_for_user(admin_a)),
            "headers_sec_a": auth_header(create_token_for_user(sec_a)),
            "headers_dev_a": auth_header(create_token_for_user(dev_a)),
            "headers_auditor_a": auth_header(create_token_for_user(auditor_a)),
            "headers_admin_b": auth_header(create_token_for_user(admin_b)),
            "headers_sec_b": auth_header(create_token_for_user(sec_b)),
        }


# ==============================================================================
# 1. AUTHENTICATION & RBAC TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_unauthenticated_requests_rejected(client: AsyncClient, multi_tenant_setup):
    """Unauthenticated access to every discovery route returns 401 Unauthorized."""
    app_id = str(multi_tenant_setup["app_a"].id)
    fake_id = str(uuid.uuid4())

    # Specifications
    res1 = await client.post("/api/v1/discovery/specifications/upload")
    assert res1.status_code == 401

    res2 = await client.post(
        "/api/v1/discovery/specifications/url",
        json={"application_id": app_id, "source_url": "https://api.authorized.test/api/v1/openapi.json"}
    )
    assert res2.status_code == 401

    res3 = await client.get("/api/v1/discovery/specifications")
    assert res3.status_code == 401

    # Crawl
    res4 = await client.post("/api/v1/discovery/crawl", json={"application_id": app_id})
    assert res4.status_code == 401

    # Endpoints
    res5 = await client.get("/api/v1/discovery/endpoints")
    assert res5.status_code == 401

    res6 = await client.get(f"/api/v1/discovery/endpoints/{fake_id}")
    assert res6.status_code == 401

    res7 = await client.patch(f"/api/v1/discovery/endpoints/{fake_id}", json={"auth_required": False})
    assert res7.status_code == 401

    res8 = await client.delete(f"/api/v1/discovery/endpoints/{fake_id}")
    assert res8.status_code == 401

    # Relationships
    res9 = await client.get("/api/v1/discovery/relationships")
    assert res9.status_code == 401


@pytest.mark.asyncio
async def test_authorized_roles_accepted(client: AsyncClient, multi_tenant_setup):
    """Admin, Security Engineer, and Developer roles are accepted for discovery actions."""
    app_id = str(multi_tenant_setup["app_a"].id)

    # 1. Security Engineer uploads spec
    res_sec = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=multi_tenant_setup["headers_sec_a"],
        data={"application_id": app_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )
    assert res_sec.status_code == 201

    # 2. Developer triggers crawl
    res_dev = await client.post(
        "/api/v1/discovery/crawl",
        headers=multi_tenant_setup["headers_dev_a"],
        json={"application_id": app_id, "seed_paths": ["/health"]}
    )
    assert res_dev.status_code == 200

    # 3. Admin updates endpoint
    ep_id = str(multi_tenant_setup["ep_a"].id)
    res_admin = await client.patch(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=multi_tenant_setup["headers_admin_a"],
        json={"risk_level": "HIGH"}
    )
    assert res_admin.status_code == 200
    assert res_admin.json()["risk_level"] == "HIGH"


@pytest.mark.asyncio
async def test_auditor_role_is_read_only(client: AsyncClient, multi_tenant_setup):
    """Auditors can read endpoints and specifications but are rejected with 403 on mutations."""
    app_id = str(multi_tenant_setup["app_a"].id)
    ep_id = str(multi_tenant_setup["ep_a"].id)
    headers_aud = multi_tenant_setup["headers_auditor_a"]

    # Read operations: permitted
    res_list = await client.get("/api/v1/discovery/endpoints", headers=headers_aud)
    assert res_list.status_code == 200

    res_specs = await client.get("/api/v1/discovery/specifications", headers=headers_aud)
    assert res_specs.status_code == 200

    res_rels = await client.get("/api/v1/discovery/relationships", headers=headers_aud)
    assert res_rels.status_code == 200

    # Mutations: strictly rejected with 403 Forbidden
    res_upload = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_aud,
        data={"application_id": app_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )
    assert res_upload.status_code == 403

    res_url = await client.post(
        "/api/v1/discovery/specifications/url",
        headers=headers_aud,
        json={"application_id": app_id, "source_url": "https://api.authorized.test/api/v1/openapi.json"}
    )
    assert res_url.status_code == 403

    res_crawl = await client.post(
        "/api/v1/discovery/crawl",
        headers=headers_aud,
        json={"application_id": app_id}
    )
    assert res_crawl.status_code == 403

    res_patch = await client.patch(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=headers_aud,
        json={"auth_required": False}
    )
    assert res_patch.status_code == 403

    res_delete = await client.delete(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=headers_aud
    )
    assert res_delete.status_code == 403


# ==============================================================================
# 2. MULTI-TENANT ISOLATION TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_cross_tenant_application_access_blocked(client: AsyncClient, multi_tenant_setup):
    """Tenant B users cannot upload specs or trigger crawl for Tenant A applications (returns 404)."""
    app_a_id = str(multi_tenant_setup["app_a"].id)
    headers_b = multi_tenant_setup["headers_sec_b"]

    # Upload spec for Tenant A's application
    res_upload = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_b,
        data={"application_id": app_a_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )
    assert res_upload.status_code == 404
    assert res_upload.json()["detail"] == "Application not found"

    # Trigger crawl for Tenant A's application
    res_crawl = await client.post(
        "/api/v1/discovery/crawl",
        headers=headers_b,
        json={"application_id": app_a_id}
    )
    assert res_crawl.status_code == 404
    assert res_crawl.json()["detail"] == "Application not found"


@pytest.mark.asyncio
async def test_cross_tenant_endpoint_access_blocked(client: AsyncClient, multi_tenant_setup):
    """Tenant B users cannot read, modify, or decommission Tenant A endpoints (returns 404)."""
    ep_a_id = str(multi_tenant_setup["ep_a"].id)
    headers_b = multi_tenant_setup["headers_sec_b"]

    # Read endpoint detail
    res_get = await client.get(f"/api/v1/discovery/endpoints/{ep_a_id}", headers=headers_b)
    assert res_get.status_code == 404
    assert res_get.json()["detail"] == "Endpoint not found"

    # Modify endpoint
    res_patch = await client.patch(
        f"/api/v1/discovery/endpoints/{ep_a_id}",
        headers=headers_b,
        json={"risk_level": "CRITICAL"}
    )
    assert res_patch.status_code == 404
    assert res_patch.json()["detail"] == "Endpoint not found"

    # Decommission endpoint
    res_del = await client.delete(f"/api/v1/discovery/endpoints/{ep_a_id}", headers=headers_b)
    assert res_del.status_code == 404
    assert res_del.json()["detail"] == "Endpoint not found"


@pytest.mark.asyncio
async def test_cross_tenant_specification_and_relationship_blocked(client: AsyncClient, multi_tenant_setup):
    """Tenant B users cannot view Tenant A specifications or relationships."""
    app_a_id = str(multi_tenant_setup["app_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]
    headers_b = multi_tenant_setup["headers_sec_b"]

    # 1. Tenant A uploads a spec
    await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_a,
        data={"application_id": app_a_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )

    # 2. Tenant B listing specifications sees nothing or gets 404 when filtering by app_a
    res_specs_filtered = await client.get(
        f"/api/v1/discovery/specifications?application_id={app_a_id}",
        headers=headers_b
    )
    assert res_specs_filtered.status_code == 404

    res_specs_b = await client.get("/api/v1/discovery/specifications", headers=headers_b)
    assert res_specs_b.status_code == 200
    assert len(res_specs_b.json()) == 0

    # 3. Tenant B listing relationships gets 404 for app_a
    res_rels_filtered = await client.get(
        f"/api/v1/discovery/relationships?application_id={app_a_id}",
        headers=headers_b
    )
    assert res_rels_filtered.status_code == 404


# ==============================================================================
# 3. SPECIFICATION INGESTION APIS TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_valid_openapi_json_and_yaml_upload(client: AsyncClient, multi_tenant_setup):
    """Verify OpenAPI JSON and YAML documents upload and persist discovered endpoints."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_sec = multi_tenant_setup["headers_sec_a"]

    # JSON Upload
    res_json = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )
    assert res_json.status_code == 201
    data_json = res_json.json()
    assert data_json["spec_type"] == "OPENAPI_V3"
    assert data_json["endpoints_discovered"] >= 3
    assert data_json["endpoints_created"] >= 1

    # YAML Upload
    res_yaml = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("orders.yaml", SAMPLE_OPENAPI_YAML, "application/x-yaml")}
    )
    assert res_yaml.status_code == 201
    data_yaml = res_yaml.json()
    assert data_yaml["title"] == "Orders API"
    assert data_yaml["endpoints_discovered"] >= 1


@pytest.mark.asyncio
async def test_valid_postman_and_har_upload(client: AsyncClient, multi_tenant_setup):
    """Verify Postman Collections and HAR traffic archives parse and catalog endpoints."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_sec = multi_tenant_setup["headers_sec_a"]

    # Postman Upload
    res_postman = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("collection.json", json.dumps(SAMPLE_POSTMAN_JSON), "application/json")}
    )
    assert res_postman.status_code == 201
    assert res_postman.json()["spec_type"] == "POSTMAN"

    # HAR Upload
    res_har = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("traffic.har", json.dumps(SAMPLE_HAR_JSON), "application/json")}
    )
    assert res_har.status_code == 201
    assert res_har.json()["spec_type"] == "HAR"


@pytest.mark.asyncio
async def test_invalid_file_content_and_unsupported_extensions_rejected(client: AsyncClient, multi_tenant_setup):
    """Malformed files, empty files, and unsupported extensions are rejected with 400 Bad Request."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_sec = multi_tenant_setup["headers_sec_a"]

    # Unsupported extension
    res_ext = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("exploit.exe", b"\x00\x01\x02", "application/octet-stream")}
    )
    assert res_ext.status_code == 400
    assert "Unsupported file format" in res_ext.json()["detail"]

    # Empty file
    res_empty = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("empty.json", b"", "application/json")}
    )
    assert res_empty.status_code == 400
    assert "empty" in res_empty.json()["detail"]

    # Malformed JSON
    res_bad = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("corrupt.json", b"{invalid json", "application/json")}
    )
    assert res_bad.status_code == 400


@pytest.mark.asyncio
async def test_oversized_specification_file_rejected(client: AsyncClient, multi_tenant_setup):
    """Files exceeding 10MB upload limit are rejected with 413 Payload Too Large."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_sec = multi_tenant_setup["headers_sec_a"]

    oversized_bytes = b" " * (10 * 1024 * 1024 + 10)
    res_large = await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_sec,
        data={"application_id": app_id},
        files={"file": ("huge.json", oversized_bytes, "application/json")}
    )
    assert res_large.status_code == 413
    assert "exceeds maximum allowed size" in res_large.json()["detail"]


@pytest.mark.asyncio
async def test_specification_url_fetch_enforces_ssrf_and_scope(client: AsyncClient, multi_tenant_setup):
    """Remote specification retrieval enforces SSRF guard and Feature 26 scope policies."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_sec = multi_tenant_setup["headers_sec_a"]

    # 1. SSRF target (cloud metadata / private IP)
    res_ssrf = await client.post(
        "/api/v1/discovery/specifications/url",
        headers=headers_sec,
        json={"application_id": app_id, "source_url": "http://169.254.169.254/latest/meta-data/"}
    )
    assert res_ssrf.status_code == 400

    # 2. Out-of-scope domain target
    res_scope = await client.post(
        "/api/v1/discovery/specifications/url",
        headers=headers_sec,
        json={"application_id": app_id, "source_url": "https://attacker.evil.com/openapi.json"}
    )
    assert res_scope.status_code == 400
    assert "does not match authorized scope domain" in res_scope.json()["detail"]

    # 3. Valid authorized URL retrieval
    res_valid = await client.post(
        "/api/v1/discovery/specifications/url",
        headers=headers_sec,
        json={"application_id": app_id, "source_url": "https://api.authorized.test/api/v1/openapi.json"}
    )
    assert res_valid.status_code == 201
    assert res_valid.json()["spec_type"] == "OPENAPI_V3"


# ==============================================================================
# 4. RUNTIME DISCOVERY APIS TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_runtime_crawl_success_and_job_status_retrieval(client: AsyncClient, multi_tenant_setup):
    """Runtime discovery crawl succeeds and job status is retrievable within tenant boundaries."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]
    headers_b = multi_tenant_setup["headers_sec_b"]

    # 1. Trigger crawl
    res_crawl = await client.post(
        "/api/v1/discovery/crawl",
        headers=headers_a,
        json={"application_id": app_id, "seed_paths": ["/health"]}
    )
    assert res_crawl.status_code == 200
    crawl_data = res_crawl.json()
    job_id = crawl_data["job_id"]
    assert crawl_data["status"] == "COMPLETED"
    assert crawl_data["request_count"] >= 1

    # 2. Tenant A queries job status
    res_job = await client.get(f"/api/v1/discovery/jobs/{job_id}", headers=headers_a)
    assert res_job.status_code == 200
    assert res_job.json()["job_id"] == job_id

    # 3. Tenant B queries same job status: rejected with 404
    res_job_b = await client.get(f"/api/v1/discovery/jobs/{job_id}", headers=headers_b)
    assert res_job_b.status_code == 404


@pytest.mark.asyncio
async def test_runtime_crawl_scope_and_environment_validation(client: AsyncClient, multi_tenant_setup):
    """Runtime crawl rejects unapproved scope and mismatched environments."""
    app_a_id = str(multi_tenant_setup["app_a"].id)
    app_b_id = str(multi_tenant_setup["app_b"].id)
    env_b_id = str(multi_tenant_setup["env_b"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]
    headers_b = multi_tenant_setup["headers_sec_b"]

    # 1. App B has NO active scope policy -> rejected with 400
    res_no_scope = await client.post(
        "/api/v1/discovery/crawl",
        headers=headers_b,
        json={"application_id": app_b_id}
    )
    assert res_no_scope.status_code == 400
    assert "No scope policy found" in res_no_scope.json()["detail"]

    # 2. App A passed environment_id of App B -> rejected with 400
    res_bad_env = await client.post(
        "/api/v1/discovery/crawl",
        headers=headers_a,
        json={"application_id": app_a_id, "environment_id": env_b_id}
    )
    assert res_bad_env.status_code == 400
    assert "does not belong" in res_bad_env.json()["detail"]


# ==============================================================================
# 5. ENDPOINT INVENTORY APIS TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_endpoint_listing_filtering_and_detail(client: AsyncClient, multi_tenant_setup):
    """Endpoint inventory supports filtering by method, risk level, search, and detail retrieval."""
    app_id = str(multi_tenant_setup["app_a"].id)
    ep_id = str(multi_tenant_setup["ep_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]

    # Filter by application_id
    res_list = await client.get(f"/api/v1/discovery/endpoints?application_id={app_id}", headers=headers_a)
    assert res_list.status_code == 200
    items = res_list.json()
    assert len(items) >= 1

    # Filter by search
    res_search = await client.get("/api/v1/discovery/endpoints?search=users", headers=headers_a)
    assert res_search.status_code == 200
    assert any("/api/v1/users" in ep["path"] for ep in res_search.json())

    # Get Detail
    res_detail = await client.get(f"/api/v1/discovery/endpoints/{ep_id}", headers=headers_a)
    assert res_detail.status_code == 200
    assert res_detail.json()["id"] == ep_id


@pytest.mark.asyncio
async def test_endpoint_safe_metadata_update_and_mass_assignment_protection(client: AsyncClient, multi_tenant_setup):
    """Updating editable metadata succeeds, while attempts to modify ownership fields are blocked."""
    ep_id = str(multi_tenant_setup["ep_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]

    # 1. Safe update
    res_patch = await client.patch(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=headers_a,
        json={"risk_level": "MEDIUM", "auth_required": False}
    )
    assert res_patch.status_code == 200
    updated = res_patch.json()
    assert updated["risk_level"] == "MEDIUM"
    assert updated["auth_required"] is False

    # 2. Mass-assignment attempt (trying to tamper with organization_id or application_id)
    res_tamper = await client.patch(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=headers_a,
        json={"organization_id": str(uuid.uuid4())}
    )
    # Extra fields are forbidden by Pydantic schema
    assert res_tamper.status_code == 422


@pytest.mark.asyncio
async def test_endpoint_soft_decommission_preserves_foreign_keys(client: AsyncClient, multi_tenant_setup):
    """DELETE softly decommissions endpoint without deleting rows, preserving downstream test foreign keys."""
    ep = multi_tenant_setup["ep_a"]
    ep_id = str(ep.id)
    app = multi_tenant_setup["app_a"]
    headers_a = multi_tenant_setup["headers_sec_a"]

    # 1. Attach downstream Scan, AttackPlan, and SecurityTest
    async with TestingSessionLocal() as session:
        scan = Scan(organization_id=app.organization_id, application_id=app.id, status=ScanStatus.COMPLETED)
        session.add(scan)
        await session.commit()
        await session.refresh(scan)

        plan = AttackPlan(application_id=app.id, scan_id=scan.id, status="APPROVED")
        session.add(plan)
        await session.commit()
        await session.refresh(plan)

        sec_test = SecurityTest(
            endpoint_id=ep.id,
            plan_id=plan.id,
            test_category="BOLA",
            status=SecurityTestStatus.PENDING,
        )
        session.add(sec_test)
        await session.commit()
        test_id = sec_test.id

    # 2. Issue DELETE to soft-decommission endpoint
    res_del = await client.delete(f"/api/v1/discovery/endpoints/{ep_id}", headers=headers_a)
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "DECOMMISSIONED"
    assert res_del.json()["discovery_status"] == DiscoveryStatus.DEPRECATED.value

    # 3. Verify endpoint still exists in database and downstream SecurityTest remains valid
    async with TestingSessionLocal() as session:
        reloaded_ep = await session.get(DiscoveredEndpoint, ep.id)
        assert reloaded_ep is not None
        assert reloaded_ep.discovery_status == DiscoveryStatus.DEPRECATED.value

        reloaded_test = await session.get(SecurityTest, test_id)
        assert reloaded_test is not None
        assert reloaded_test.endpoint_id == ep.id


# ==============================================================================
# 6. RESOURCE RELATIONSHIPS TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_resource_relationships_listing(client: AsyncClient, multi_tenant_setup):
    """Resource relationships are tenant-isolated and support filtering by application."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]

    res = await client.get(f"/api/v1/discovery/relationships?application_id={app_id}", headers=headers_a)
    assert res.status_code == 200
    rels = res.json()
    assert len(rels) >= 1
    assert rels[0]["source_resource"] == "users"
    assert rels[0]["target_resource"] == "orders"


# ==============================================================================
# 7. AUDIT EVENT LOGGING TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_audit_events_recorded_on_discovery_actions(client: AsyncClient, multi_tenant_setup):
    """Discovery operations record immutable audit events in the append-only audit log."""
    app_id = str(multi_tenant_setup["app_a"].id)
    headers_a = multi_tenant_setup["headers_sec_a"]
    ep_id = str(multi_tenant_setup["ep_a"].id)

    # 1. Ingest specification
    await client.post(
        "/api/v1/discovery/specifications/upload",
        headers=headers_a,
        data={"application_id": app_id},
        files={"file": ("openapi.json", json.dumps(SAMPLE_OPENAPI_JSON), "application/json")}
    )

    # 2. Update endpoint
    await client.patch(
        f"/api/v1/discovery/endpoints/{ep_id}",
        headers=headers_a,
        json={"risk_level": "CRITICAL"}
    )

    # 3. Decommission endpoint
    await client.delete(f"/api/v1/discovery/endpoints/{ep_id}", headers=headers_a)

    # 4. Check AuditLog entries
    async with TestingSessionLocal() as session:
        audit_res = await session.execute(
            select(AuditLog).where(AuditLog.organization_id == multi_tenant_setup["org_a"].id)
        )
        events = audit_res.scalars().all()
        event_types = {e.event_type for e in events}

        assert "DISCOVERY_SPEC_INGESTED" in event_types
        assert "ENDPOINT_METADATA_UPDATED" in event_types
        assert "ENDPOINT_DECOMMISSIONED" in event_types

