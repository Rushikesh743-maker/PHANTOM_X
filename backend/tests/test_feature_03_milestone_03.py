import uuid
import pytest
import jwt
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import (
    UserRole,
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
)
from app.features.application_intelligence.api_inventory_mapping.schemas import (
    TopologyGraphResponse,
    EndpointLineageProfile,
    CoverageGapsReport,
    TestingPriorityReport,
    RelationshipClassification,
    GapType,
    TestingPriorityCategory,
)
from tests.conftest import TestingSessionLocal


# ==============================================================================
# AUTH & TEST FIXTURES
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


@pytest.fixture
async def inventory_test_setup():
    """
    Sets up multi-tenant environment with applications, environments, endpoints, and users.
    Org A (Alpha): Admin, SecEng, Dev, Auditor, App A (with endpoints), App Empty (0 endpoints), Env Prod, Env Staging
    Org B (Beta): Admin B, App B, Env B
    """
    async with TestingSessionLocal() as db:
        # 1. Organization A
        org_a = Organization(name="Tenant Alpha Corp", slug=f"alpha-{uuid.uuid4().hex[:8]}")
        # 2. Organization B
        org_b = Organization(name="Tenant Beta Corp", slug=f"beta-{uuid.uuid4().hex[:8]}")
        db.add_all([org_a, org_b])
        await db.flush()

        # Users for Org A
        admin_a = User(
            organization_id=org_a.id,
            email="admin.a@alpha.local",
            full_name="Admin Alpha",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        sec_eng_a = User(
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

        # Users for Org B
        admin_b = User(
            organization_id=org_b.id,
            email="admin.b@beta.local",
            full_name="Admin Beta",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )

        db.add_all([admin_a, sec_eng_a, dev_a, auditor_a, admin_b])
        await db.flush()

        # Applications
        app_a = Application(
            organization_id=org_a.id,
            name="Alpha Banking Core",
            target_url="https://api.alpha.local",
            status="ACTIVE",
            profiling_status="PROFILED",
            discovery_ready=True,
        )
        app_a_empty = Application(
            organization_id=org_a.id,
            name="Alpha Empty App",
            target_url="https://empty.alpha.local",
            status="ACTIVE",
            profiling_status="UNPROFILED",
            discovery_ready=False,
        )
        app_b = Application(
            organization_id=org_b.id,
            name="Beta Commerce Service",
            target_url="https://api.beta.local",
            status="ACTIVE",
            profiling_status="PROFILED",
            discovery_ready=True,
        )
        db.add_all([app_a, app_a_empty, app_b])
        await db.flush()

        # Environments
        env_a_prod = ApplicationEnvironment(
            application_id=app_a.id,
            name="production",
            base_url="https://api.alpha.local",
            env_type="production",
        )
        env_a_staging = ApplicationEnvironment(
            application_id=app_a.id,
            name="staging",
            base_url="https://staging.alpha.local",
            env_type="staging",
        )
        env_b = ApplicationEnvironment(
            application_id=app_b.id,
            name="production",
            base_url="https://api.beta.local",
            env_type="production",
        )
        db.add_all([env_a_prod, env_a_staging, env_b])
        await db.flush()

        # Endpoints for App A
        ep1_user = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_prod.id,
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.POST,
            auth_required=True,
            parameters=[],
            response_codes=[201],
            risk_level=EndpointRiskLevel.HIGH,
            discovery_source="OPENAPI_SPEC",
            discovery_status="ACTIVE",
            confidence_score=0.95,
            request_schema={"type": "object", "properties": {"name": {"type": "string"}}},
            response_schema={"type": "object", "properties": {"id": {"type": "string"}}},
            raw_metadata={"tags": ["Users"]},
        )
        ep2_order = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_prod.id,
            path="/api/v1/orders",
            normalized_path="/api/v1/orders",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[{"name": "user_id", "in": "query", "type": "string", "required": True}],
            response_codes=[200],
            risk_level=EndpointRiskLevel.MEDIUM,
            discovery_source="OPENAPI_SPEC",
            discovery_status="ACTIVE",
            confidence_score=0.90,
            request_schema={},
            response_schema={"type": "object", "properties": {"order_id": {"type": "string"}}},
            raw_metadata={"tags": ["Orders"]},
        )
        ep3_feedback = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_prod.id,
            path="/api/v1/public/feedback",
            normalized_path="/api/v1/public/feedback",
            method=HttpMethod.POST,
            auth_required=False,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.LOW,
            discovery_source="RUNTIME_PASSIVE",
            discovery_status="ACTIVE",
            confidence_score=0.85,
            request_schema={},
            response_schema={},
            raw_metadata={},
        )
        ep4_orphan = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_staging.id,
            path="/api/v1/legacy/export",
            normalized_path="/api/v1/legacy/export",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.UNASSESSED,
            discovery_source="MANUAL",
            discovery_status="ACTIVE",
            confidence_score=0.50,
            request_schema={},
            response_schema={},
            raw_metadata={},
        )
        ep5_admin = DiscoveredEndpoint(
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_prod.id,
            path="/api/v1/admin/users/{id}",
            normalized_path="/api/v1/admin/users/{id}",
            method=HttpMethod.DELETE,
            auth_required=True,
            parameters=[{"name": "id", "in": "path", "type": "string", "required": True}],
            response_codes=[204],
            risk_level=EndpointRiskLevel.CRITICAL,
            discovery_source="OPENAPI_SPEC",
            discovery_status="ACTIVE",
            confidence_score=0.98,
            request_schema={},
            response_schema={"type": "object"},
            raw_metadata={"tags": ["Admin", "Users"]},
        )

        # Endpoint for App B
        ep_b = DiscoveredEndpoint(
            organization_id=org_b.id,
            application_id=app_b.id,
            environment_id=env_b.id,
            path="/api/v1/beta/status",
            normalized_path="/api/v1/beta/status",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.LOW,
            discovery_source="OPENAPI_SPEC",
            discovery_status="ACTIVE",
            confidence_score=0.99,
            request_schema={},
            response_schema={},
            raw_metadata={},
        )

        db.add_all([ep1_user, ep2_order, ep3_feedback, ep4_orphan, ep5_admin, ep_b])

        # Resource containment relationship in App A
        rel = ResourceRelationship(
            application_id=app_a.id,
            source_resource="users",
            target_resource="orders",
            relationship_type="CONTAINS",
            is_bidirectional=False,
        )
        db.add(rel)

        await db.commit()

        tokens = {
            "admin_a": create_token_for_user(admin_a),
            "sec_eng_a": create_token_for_user(sec_eng_a),
            "dev_a": create_token_for_user(dev_a),
            "auditor_a": create_token_for_user(auditor_a),
            "admin_b": create_token_for_user(admin_b),
        }

        return {
            "org_a": org_a,
            "org_b": org_b,
            "app_a": app_a,
            "app_a_empty": app_a_empty,
            "app_b": app_b,
            "env_a_prod": env_a_prod,
            "env_a_staging": env_a_staging,
            "env_b": env_b,
            "ep1_user": ep1_user,
            "ep2_order": ep2_order,
            "ep3_feedback": ep3_feedback,
            "ep4_orphan": ep4_orphan,
            "ep5_admin": ep5_admin,
            "ep_b": ep_b,
            "tokens": tokens,
            "headers_admin_a": auth_header(tokens["admin_a"]),
            "headers_sec_eng_a": auth_header(tokens["sec_eng_a"]),
            "headers_dev_a": auth_header(tokens["dev_a"]),
            "headers_auditor_a": auth_header(tokens["auditor_a"]),
            "headers_admin_b": auth_header(tokens["admin_b"]),
        }


# ==============================================================================
# 1. AUTHENTICATED TOPOLOGY ACCESS
# ==============================================================================

@pytest.mark.asyncio
async def test_01_authenticated_topology_access(client: AsyncClient, inventory_test_setup):
    """GET /api/v1/inventory/topology returns nodes, edges, clusters, and summary metrics."""
    s = inventory_test_setup
    res = await client.get(
        f"/api/v1/inventory/topology?application_id={s['app_a'].id}",
        headers=s["headers_sec_eng_a"],
    )
    assert res.status_code == 200
    data = res.json()
    model = TopologyGraphResponse(**data)
    assert model.application_id == s["app_a"].id
    assert model.total_endpoints == 5
    assert len(model.nodes) == 5
    assert len(model.clusters) > 0
    # Verify parameter summary exists without raw schemas
    assert all(hasattr(n, "parameters_summary") for n in model.nodes)


# ==============================================================================
# 2. GROUPED INVENTORY ACCESS
# ==============================================================================

@pytest.mark.asyncio
async def test_02_grouped_inventory_access(client: AsyncClient, inventory_test_setup):
    """GET /api/v1/inventory/grouped returns inventory clustered by grouping strategy."""
    s = inventory_test_setup
    res = await client.get(
        f"/api/v1/inventory/grouped?application_id={s['app_a'].id}&group_by=resource",
        headers=s["headers_sec_eng_a"],
    )
    assert res.status_code == 200
    data = res.json()
    model = TopologyGraphResponse(**data)
    assert model.cluster_by == "resource"
    assert len(model.clusters) >= 2
    cluster_names = {c.name for c in model.clusters}
    assert "users" in cluster_names
    assert "orders" in cluster_names


# ==============================================================================
# 3. ENDPOINT LINEAGE ACCESS
# ==============================================================================

@pytest.mark.asyncio
async def test_03_endpoint_lineage_access(client: AsyncClient, inventory_test_setup):
    """GET /api/v1/inventory/endpoints/{id}/lineage returns upstream/downstream dependencies."""
    s = inventory_test_setup
    # ep1_user produces 'id', ep2_order consumes 'user_id'
    res = await client.get(
        f"/api/v1/inventory/endpoints/{s['ep2_order'].id}/lineage?application_id={s['app_a'].id}",
        headers=s["headers_sec_eng_a"],
    )
    assert res.status_code == 200
    data = res.json()
    model = EndpointLineageProfile(**data)
    assert model.endpoint_id == s["ep2_order"].id
    assert model.total_incoming >= 1
    assert model.is_orphan is False
    assert model.incoming[0].source_endpoint_id == s["ep1_user"].id


# ==============================================================================
# 4. COVERAGE-GAP ACCESS
# ==============================================================================

@pytest.mark.asyncio
async def test_04_coverage_gap_access(client: AsyncClient, inventory_test_setup):
    """GET /api/v1/inventory/gaps returns orphans, missing schemas, unauthenticated mutations."""
    s = inventory_test_setup
    res = await client.get(
        f"/api/v1/inventory/gaps?application_id={s['app_a'].id}",
        headers=s["headers_sec_eng_a"],
    )
    assert res.status_code == 200
    data = res.json()
    model = CoverageGapsReport(**data)
    assert model.total_endpoints_analyzed == 5
    gap_types = {f.gap_type for f in model.findings}
    assert GapType.ORPHAN_ENDPOINT in gap_types
    assert GapType.UNAUTHENTICATED_MUTATION in gap_types


# ==============================================================================
# 5. TESTING-PRIORITY ACCESS
# ==============================================================================

@pytest.mark.asyncio
async def test_05_testing_priority_access(client: AsyncClient, inventory_test_setup):
    """GET /api/v1/inventory/testing-priorities returns ranked candidates with deterministic scores."""
    s = inventory_test_setup
    res = await client.get(
        f"/api/v1/inventory/testing-priorities?application_id={s['app_a'].id}",
        headers=s["headers_sec_eng_a"],
    )
    assert res.status_code == 200
    data = res.json()
    model = TestingPriorityReport(**data)
    assert model.total_candidates == 5
    # Highest score candidate should be DELETE /api/v1/admin/users/{id}
    top = model.candidates[0]
    assert top.endpoint_id == s["ep5_admin"].id
    assert top.priority_score >= 75.0
    assert top.priority_category == TestingPriorityCategory.CRITICAL
    assert "CRITICAL_RISK_TIER" in top.contributing_signals


# ==============================================================================
# 6. MISSING AUTHENTICATION REJECTION
# ==============================================================================

@pytest.mark.asyncio
async def test_06_missing_authentication_rejection(client: AsyncClient, inventory_test_setup):
    """All inventory endpoints reject requests missing authorization headers with 401."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id

    endpoints = [
        f"/api/v1/inventory/topology?application_id={app_id}",
        f"/api/v1/inventory/grouped?application_id={app_id}",
        f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}",
        f"/api/v1/inventory/gaps?application_id={app_id}",
        f"/api/v1/inventory/testing-priorities?application_id={app_id}",
    ]

    for path in endpoints:
        res = await client.get(path)
        assert res.status_code == 401, f"Expected 401 for unauthenticated {path}, got {res.status_code}"


# ==============================================================================
# 7. INVALID UUID HANDLING
# ==============================================================================

@pytest.mark.asyncio
async def test_07_invalid_uuid_handling(client: AsyncClient, inventory_test_setup):
    """Malformed UUID query or path parameters return 422 Unprocessable Entity."""
    s = inventory_test_setup
    res_app = await client.get(
        "/api/v1/inventory/topology?application_id=invalid-uuid",
        headers=s["headers_admin_a"],
    )
    assert res_app.status_code == 422

    res_env = await client.get(
        f"/api/v1/inventory/topology?application_id={s['app_a'].id}&environment_id=invalid-env-uuid",
        headers=s["headers_admin_a"],
    )
    assert res_env.status_code == 422

    res_lineage = await client.get(
        f"/api/v1/inventory/endpoints/not-a-uuid/lineage?application_id={s['app_a'].id}",
        headers=s["headers_admin_a"],
    )
    assert res_lineage.status_code == 422


# ==============================================================================
# 8. CROSS-TENANT APPLICATION REJECTION
# ==============================================================================

@pytest.mark.asyncio
async def test_08_cross_tenant_application_rejection(client: AsyncClient, inventory_test_setup):
    """Requests targeting applications belonging to another organization return 404."""
    s = inventory_test_setup
    # Admin B (Org B) requests App A (Org A)
    res = await client.get(
        f"/api/v1/inventory/topology?application_id={s['app_a'].id}",
        headers=s["headers_admin_b"],
    )
    assert res.status_code == 404
    assert "not found or access denied" in res.json()["detail"].lower()

    res_gaps = await client.get(
        f"/api/v1/inventory/gaps?application_id={s['app_a'].id}",
        headers=s["headers_admin_b"],
    )
    assert res_gaps.status_code == 404


# ==============================================================================
# 9. CROSS-APPLICATION ENVIRONMENT REJECTION
# ==============================================================================

@pytest.mark.asyncio
async def test_09_cross_application_environment_rejection(client: AsyncClient, inventory_test_setup):
    """Requests passing an environment_id that does not belong to the application return 404."""
    s = inventory_test_setup
    # Requesting App A with Env B (which belongs to App B)
    res = await client.get(
        f"/api/v1/inventory/topology?application_id={s['app_a'].id}&environment_id={s['env_b'].id}",
        headers=s["headers_admin_a"],
    )
    assert res.status_code == 404
    assert "environment" in res.json()["detail"].lower()


# ==============================================================================
# 10. RBAC PERMISSIONS FOR ADMIN
# ==============================================================================

@pytest.mark.asyncio
async def test_10_rbac_permissions_admin(client: AsyncClient, inventory_test_setup):
    """UserRole.ADMIN has full access to all inventory endpoints."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id
    headers = s["headers_admin_a"]

    assert (await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/grouped?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/testing-priorities?application_id={app_id}", headers=headers)).status_code == 200


# ==============================================================================
# 11. RBAC PERMISSIONS FOR SECURITY_ENGINEER
# ==============================================================================

@pytest.mark.asyncio
async def test_11_rbac_permissions_security_engineer(client: AsyncClient, inventory_test_setup):
    """UserRole.SECURITY_ENGINEER has full access to all inventory endpoints."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id
    headers = s["headers_sec_eng_a"]

    assert (await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/grouped?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/testing-priorities?application_id={app_id}", headers=headers)).status_code == 200


# ==============================================================================
# 12. RBAC PERMISSIONS FOR DEVELOPER
# ==============================================================================

@pytest.mark.asyncio
async def test_12_rbac_permissions_developer(client: AsyncClient, inventory_test_setup):
    """UserRole.DEVELOPER has access to all inventory endpoints."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id
    headers = s["headers_dev_a"]

    assert (await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/grouped?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/testing-priorities?application_id={app_id}", headers=headers)).status_code == 200


# ==============================================================================
# 13. AUDITOR READ-ONLY BEHAVIOR
# ==============================================================================

@pytest.mark.asyncio
async def test_13_auditor_read_only_behavior(client: AsyncClient, inventory_test_setup):
    """UserRole.AUDITOR has read access to all inventory endpoints without mutation permissions."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id
    headers = s["headers_auditor_a"]

    # AUDITOR can read all 5 inventory endpoints
    assert (await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/grouped?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)).status_code == 200
    assert (await client.get(f"/api/v1/inventory/testing-priorities?application_id={app_id}", headers=headers)).status_code == 200


# ==============================================================================
# 14. EMPTY INVENTORY RESPONSES
# ==============================================================================

@pytest.mark.asyncio
async def test_14_empty_inventory_responses(client: AsyncClient, inventory_test_setup):
    """Applications with zero discovered endpoints return 200 with valid empty payload structures."""
    s = inventory_test_setup
    empty_app_id = s["app_a_empty"].id
    headers = s["headers_admin_a"]

    res_topo = await client.get(f"/api/v1/inventory/topology?application_id={empty_app_id}", headers=headers)
    assert res_topo.status_code == 200
    topo_data = res_topo.json()
    assert topo_data["total_endpoints"] == 0
    assert topo_data["nodes"] == []
    assert topo_data["edges"] == []
    assert topo_data["clusters"] == []

    res_gaps = await client.get(f"/api/v1/inventory/gaps?application_id={empty_app_id}", headers=headers)
    assert res_gaps.status_code == 200
    gaps_data = res_gaps.json()
    assert gaps_data["total_endpoints_analyzed"] == 0
    assert gaps_data["findings"] == []

    res_priorities = await client.get(f"/api/v1/inventory/testing-priorities?application_id={empty_app_id}", headers=headers)
    assert res_priorities.status_code == 200
    priorities_data = res_priorities.json()
    assert priorities_data["total_candidates"] == 0
    assert priorities_data["candidates"] == []


# ==============================================================================
# 15. INVALID GROUPING VALUES
# ==============================================================================

@pytest.mark.asyncio
async def test_15_invalid_grouping_values(client: AsyncClient, inventory_test_setup):
    """Passing unsupported grouping or clustering parameter values returns 400 Bad Request."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    headers = s["headers_admin_a"]

    # Invalid cluster_by on /topology
    res1 = await client.get(f"/api/v1/inventory/topology?application_id={app_id}&cluster_by=invalid_strategy", headers=headers)
    assert res1.status_code == 400
    assert "supported values" in res1.json()["detail"].lower()

    # Invalid group_by on /grouped
    res2 = await client.get(f"/api/v1/inventory/grouped?application_id={app_id}&group_by=unsupported_dimension", headers=headers)
    assert res2.status_code == 400
    assert "supported values" in res2.json()["detail"].lower()


# ==============================================================================
# 16. NO OUTBOUND NETWORK ACTIVITY
# ==============================================================================

@pytest.mark.asyncio
async def test_16_no_outbound_network_activity(client: AsyncClient, inventory_test_setup, monkeypatch):
    """Inventory endpoints operate entirely offline on local database state with zero outbound network calls."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    headers = s["headers_sec_eng_a"]

    def forbid_network(*args, **kwargs):
        raise AssertionError("Outbound network activity is strictly forbidden on inventory mapping endpoints!")

    import socket
    monkeypatch.setattr(socket, "create_connection", forbid_network)

    res = await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)
    assert res.status_code == 200

    res_gaps = await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)
    assert res_gaps.status_code == 200


# ==============================================================================
# 17. EXISTING FEATURE 3 RESPONSE CONTRACT CONSISTENCY
# ==============================================================================

@pytest.mark.asyncio
async def test_17_response_contract_consistency(client: AsyncClient, inventory_test_setup):
    """Responses adhere strictly to the established Feature 3 Pydantic schemas without deviation."""
    s = inventory_test_setup
    app_id = s["app_a"].id
    ep_id = s["ep1_user"].id
    headers = s["headers_sec_eng_a"]

    # 1. Topology
    res_topo = await client.get(f"/api/v1/inventory/topology?application_id={app_id}", headers=headers)
    assert res_topo.status_code == 200
    TopologyGraphResponse.model_validate(res_topo.json())

    # 2. Grouped
    res_grouped = await client.get(f"/api/v1/inventory/grouped?application_id={app_id}&group_by=path", headers=headers)
    assert res_grouped.status_code == 200
    TopologyGraphResponse.model_validate(res_grouped.json())

    # 3. Lineage
    res_lineage = await client.get(f"/api/v1/inventory/endpoints/{ep_id}/lineage?application_id={app_id}", headers=headers)
    assert res_lineage.status_code == 200
    EndpointLineageProfile.model_validate(res_lineage.json())

    # 4. Gaps
    res_gaps = await client.get(f"/api/v1/inventory/gaps?application_id={app_id}", headers=headers)
    assert res_gaps.status_code == 200
    CoverageGapsReport.model_validate(res_gaps.json())

    # 5. Priorities
    res_priorities = await client.get(f"/api/v1/inventory/testing-priorities?application_id={app_id}", headers=headers)
    assert res_priorities.status_code == 200
    TestingPriorityReport.model_validate(res_priorities.json())

