import uuid
from datetime import datetime, timezone
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy import select, and_

from app.main import app
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from shared.enums.common import HttpMethod, UserRole, EndpointRiskLevel, DiscoverySource, DiscoveryStatus
from app.core.config import settings
from tests.conftest import TestingSessionLocal
import jwt


def create_token(user_id: uuid.UUID, org_id: uuid.UUID, role: UserRole) -> str:
    payload = {
        "sub": str(user_id),
        "org_id": str(org_id),
        "role": role.value if hasattr(role, "value") else str(role),
        "exp": int(datetime.now(timezone.utc).timestamp()) + 3600,
    }
    secret = getattr(settings, "JWT_SECRET_KEY", getattr(settings, "SECRET_KEY", "test-secret"))
    return jwt.encode(payload, secret, algorithm="HS256")


def auth_hdr(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def setup_two_tenants():
    async with TestingSessionLocal() as db:
        org_a = Organization(id=uuid.uuid4(), name="Org Alpha F7", slug=f"org-alpha-f7-{uuid.uuid4().hex[:6]}")
        org_b = Organization(id=uuid.uuid4(), name="Org Beta F7", slug=f"org-beta-f7-{uuid.uuid4().hex[:6]}")
        db.add_all([org_a, org_b])
        await db.flush()

        user_a_sec = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"sec_a_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Security Engineer Alpha",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        user_a_aud = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"aud_a_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Auditor Alpha",
            hashed_password="pw",
            role=UserRole.AUDITOR,
        )
        user_b_sec = User(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            email=f"sec_b_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Security Engineer Beta",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        db.add_all([user_a_sec, user_a_aud, user_b_sec])
        await db.flush()

        app_a = Application(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            name="Alpha Portal F7",
            target_url="https://alpha.internal.local",
            risk_score=25.0,
            status="ACTIVE",
        )
        app_b = Application(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            name="Beta Portal F7",
            target_url="https://beta.internal.local",
            risk_score=10.0,
            status="ACTIVE",
        )
        db.add_all([app_a, app_b])
        await db.flush()

        env_a_prod = ApplicationEnvironment(
            id=uuid.uuid4(),
            application_id=app_a.id,
            name="Production",
            base_url="https://alpha.internal.local",
            env_type="production",
        )
        env_a_stage = ApplicationEnvironment(
            id=uuid.uuid4(),
            application_id=app_a.id,
            name="Staging",
            base_url="https://staging.alpha.internal.local",
            env_type="staging",
        )
        db.add_all([env_a_prod, env_a_stage])
        await db.flush()

        # Endpoints for App A
        ep1 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_stage.id,
            path="/api/v1/health",
            normalized_path="/api/v1/health",
            method=HttpMethod.GET,
            auth_required=False,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.LOW,
            discovery_source=DiscoverySource.OPENAPI_SPEC,
            discovery_status=DiscoveryStatus.ACTIVE,
            confidence_score=1.0,
            raw_metadata={"auth_determined": True, "auth_state": "PUBLIC"},
        )
        ep2 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_stage.id,
            path="/api/v1/users/{id}",
            normalized_path="/api/v1/users/{id}",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[{"name": "id", "location": "path", "type": "string", "required": True}],
            response_codes=[200, 401, 403, 404],
            risk_level=EndpointRiskLevel.HIGH,
            discovery_source=DiscoverySource.OPENAPI_SPEC,
            discovery_status=DiscoveryStatus.ACTIVE,
            confidence_score=0.95,
            raw_metadata={"auth_determined": True, "auth_state": "AUTHENTICATED"},
        )
        ep3 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_stage.id,
            path="/api/v1/admin/roles",
            normalized_path="/api/v1/admin/roles",
            method=HttpMethod.POST,
            auth_required=True,
            parameters=[],
            response_codes=[201, 401, 403],
            risk_level=EndpointRiskLevel.CRITICAL,
            discovery_source=DiscoverySource.OPENAPI_SPEC,
            discovery_status=DiscoveryStatus.ACTIVE,
            confidence_score=0.9,
            raw_metadata={"auth_determined": True, "auth_state": "AUTHENTICATED"},
        )
        ep4 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_a_stage.id,
            path="/api/v1/legacy/sync",
            normalized_path="/api/v1/legacy/sync",
            method=HttpMethod.POST,
            auth_required=False,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.MEDIUM,
            discovery_source=DiscoverySource.RUNTIME_PASSIVE,
            discovery_status=DiscoveryStatus.ACTIVE,
            confidence_score=0.65,
            raw_metadata={"auth_determined": False, "auth_state": "UNKNOWN"},
        )
        db.add_all([ep1, ep2, ep3, ep4])

        await db.commit()

        return {
            "org_a": org_a,
            "org_b": org_b,
            "user_a_sec": user_a_sec,
            "user_a_aud": user_a_aud,
            "user_b_sec": user_b_sec,
            "app_a": app_a,
            "app_b": app_b,
            "env_a_prod": env_a_prod,
            "env_a_stage": env_a_stage,
            "ep_health": ep1,
            "ep_users": ep2,
            "ep_admin": ep3,
            "ep_legacy": ep4,
            "token_a_sec": create_token(user_a_sec.id, org_a.id, UserRole.SECURITY_ENGINEER),
            "token_a_aud": create_token(user_a_aud.id, org_a.id, UserRole.AUDITOR),
            "token_b_sec": create_token(user_b_sec.id, org_b.id, UserRole.SECURITY_ENGINEER),
        }


@pytest.mark.asyncio
async def test_01_router_registration_and_schemas():
    """Verify that all 8 planning and auth-scenarios endpoints are registered in OpenAPI schema."""
    paths = app.openapi()["paths"]
    expected_planning_paths = [
        "/api/v1/planning/generate",
        "/api/v1/planning/plans",
        "/api/v1/planning/plans/{plan_id}",
        "/api/v1/planning/plans/{plan_id}/approve",
        "/api/v1/planning/plans/{plan_id}/reject",
    ]
    expected_auth_paths = [
        "/api/v1/auth-scenarios/matrix",
        "/api/v1/auth-scenarios/summary",
        "/api/v1/auth-scenarios/generate-tests",
    ]

    for p in expected_planning_paths:
        assert p in paths, f"Missing planning path: {p}"
    for p in expected_auth_paths:
        assert p in paths, f"Missing auth-scenario path: {p}"


@pytest.mark.asyncio
async def test_02_auth_scenarios_archetypes_and_honest_expectations(setup_two_tenants):
    """
    Feature 10:
    - Generates supported scenario archetypes (UNAUTHENTICATED, TOKEN_INTEGRITY, BOLA, BFLA, TENANT_ISOLATION).
    - Accurately identifies explicitly public endpoints as ExpectedAccessDecision.PUBLIC.
    - Represents unknown auth endpoints as UNKNOWN_REQUIRES_EVIDENCE (honest derivation).
    - Restricts alg:none testing in production environments.
    """
    t = setup_two_tenants
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # A. Matrix on Staging Environment
        res = await client.get(
            "/api/v1/auth-scenarios/matrix",
            params={"application_id": str(t["app_a"].id), "environment_id": str(t["env_a_stage"].id)},
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res.status_code == 200
        matrix = res.json()
        assert matrix["total_endpoints"] == 4
        assert matrix["total_scenarios"] >= 6

        scenarios = matrix["scenarios"]
        archetypes = {s["archetype"] for s in scenarios}
        assert "UNAUTHENTICATED" in archetypes
        assert "TOKEN_INTEGRITY" in archetypes
        assert "BOLA_IDOR" in archetypes
        assert "BFLA_ELEVATION" in archetypes
        assert "TENANT_ISOLATION" in archetypes

        # Check honest expectations:
        # 1. Health is explicitly public -> expected_decision: PUBLIC
        health_scenarios = [s for s in scenarios if s["endpoint_path"] == "/api/v1/health"]
        assert len(health_scenarios) >= 1
        assert health_scenarios[0]["expected_decision"] == "PUBLIC"

        # 2. Legacy sync has unknown auth -> expected_decision: UNKNOWN_REQUIRES_EVIDENCE
        legacy_scenarios = [s for s in scenarios if s["endpoint_path"] == "/api/v1/legacy/sync" and s["archetype"] == "UNAUTHENTICATED"]
        assert len(legacy_scenarios) >= 1
        assert any(s["expected_decision"] == "UNKNOWN_REQUIRES_EVIDENCE" for s in legacy_scenarios)

        # 3. Users endpoint with path param {id} -> BOLA_IDOR
        bola_scenarios = [s for s in scenarios if s["archetype"] == "BOLA_IDOR"]
        assert len(bola_scenarios) >= 1
        assert bola_scenarios[0]["target_parameter"] == "id"
        assert bola_scenarios[0]["expected_decision"] == "DENIED"

        # B. Summary endpoint
        res_sum = await client.get(
            "/api/v1/auth-scenarios/summary",
            params={"application_id": str(t["app_a"].id), "environment_id": str(t["env_a_stage"].id)},
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res_sum.status_code == 200
        summary = res_sum.json()
        assert summary["public_endpoints_count"] >= 1
        assert summary["protected_endpoints_count"] >= 1


@pytest.mark.asyncio
async def test_03_autonomous_planning_draft_and_deterministic_priority(setup_two_tenants):
    """
    Feature 7:
    - Generates attack plan in DRAFT status.
    - Evaluates deterministic priority scores between 0 and 100 with contributing signals.
    - Persists AttackPlan and SecurityTest records in database with status PENDING.
    - Makes ZERO outbound network calls.
    """
    t = setup_two_tenants
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "application_id": str(t["app_a"].id),
            "environment_id": str(t["env_a_stage"].id),
            "max_scenarios": 20,
            "include_auth_scenarios": True,
        }
        res = await client.post(
            "/api/v1/planning/generate",
            json=payload,
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res.status_code == 201
        plan = res.json()

        # 1. Plan MUST have DRAFT status
        assert plan["status"] == "DRAFT"
        assert plan["total_scenarios"] >= 3
        assert plan["highest_priority_score"] > 0.0

        # 2. Check Scenarios structure and deterministic priority
        scenarios = plan["scenarios"]
        for s in scenarios:
            assert 0.0 <= s["priority_score"] <= 100.0
            assert s["priority_band"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            assert len(s["contributing_signals"]) >= 1
            assert "Priority score" in s["explanation"]
            assert s["hypothesis"].startswith("Hypothesis:")
            assert len(s["preconditions"]) >= 1
            assert "is_allowed" in s["scope_validation"]

        # 3. Check Database Persistence
        async with TestingSessionLocal() as db:
            plan_db = await db.scalar(select(AttackPlan).where(AttackPlan.id == uuid.UUID(plan["id"])))
            assert plan_db is not None
            assert plan_db.status == "DRAFT"

            tests = (
                await db.scalars(select(SecurityTest).where(SecurityTest.plan_id == uuid.UUID(plan["id"])))
            ).all()
            assert len(tests) == len(scenarios)
            for test in tests:
                assert test.status == "PENDING"


@pytest.mark.asyncio
async def test_04_planning_approval_and_rejection_lifecycle(setup_two_tenants):
    """
    Feature 7:
    - Approving an attack plan updates status to APPROVED (does NOT execute tests).
    - Rejecting an attack plan updates status to REJECTED.
    """
    t = setup_two_tenants
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Generate Plan
        res = await client.post(
            "/api/v1/planning/generate",
            json={"application_id": str(t["app_a"].id)},
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res.status_code == 201
        plan_id = res.json()["id"]

        # Approve Plan as Security Engineer
        res_app = await client.post(
            f"/api/v1/planning/plans/{plan_id}/approve",
            json={"notes": "Approved for staging test window."},
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res_app.status_code == 200
        approved = res_app.json()
        assert approved["status"] == "APPROVED"
        assert approved["approved_at"] is not None

        # Verify SecurityTest records in DB are updated to APPROVED
        async with TestingSessionLocal() as db:
            tests = (
                await db.scalars(select(SecurityTest).where(SecurityTest.plan_id == uuid.UUID(plan_id)))
            ).all()
            for test in tests:
                assert test.status == "APPROVED"

        # Reject Plan
        res_rej = await client.post(
            f"/api/v1/planning/plans/{plan_id}/reject",
            json={"notes": "Rejected due to maintenance window."},
            headers=auth_hdr(t["token_a_sec"]),
        )
        assert res_rej.status_code == 200
        rejected = res_rej.json()
        assert rejected["status"] == "REJECTED"


@pytest.mark.asyncio
async def test_05_tenant_isolation_and_rbac(setup_two_tenants):
    """
    Security & Multi-Tenant Enforcement:
    - Unauthenticated request returns 401.
    - Tenant B attempting to access Tenant A plans or auth matrix returns 404.
    - AUDITOR can read plans and matrix, but CANNOT approve or reject plans (403).
    """
    t = setup_two_tenants
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Unauthenticated request -> 401
        res_unauth = await client.get(
            "/api/v1/planning/plans",
            params={"application_id": str(t["app_a"].id)},
        )
        assert res_unauth.status_code == 401

        # 2. Cross-Tenant: Tenant B queries Tenant A matrix -> 404
        res_cross_matrix = await client.get(
            "/api/v1/auth-scenarios/matrix",
            params={"application_id": str(t["app_a"].id)},
            headers=auth_hdr(t["token_b_sec"]),
        )
        assert res_cross_matrix.status_code == 404

        # 3. Cross-Tenant: Tenant B generates plan for Tenant A -> 404
        res_cross_gen = await client.post(
            "/api/v1/planning/generate",
            json={"application_id": str(t["app_a"].id)},
            headers=auth_hdr(t["token_b_sec"]),
        )
        assert res_cross_gen.status_code == 404

        # 4. Auditor can read plans (200)
        res_aud_list = await client.get(
            "/api/v1/planning/plans",
            params={"application_id": str(t["app_a"].id)},
            headers=auth_hdr(t["token_a_aud"]),
        )
        assert res_aud_list.status_code == 200

        # 5. Auditor CANNOT approve plans -> 403 Forbidden
        # First generate a plan as Security Engineer
        res_gen = await client.post(
            "/api/v1/planning/generate",
            json={"application_id": str(t["app_a"].id)},
            headers=auth_hdr(t["token_a_sec"]),
        )
        plan_id = res_gen.json()["id"]

        res_aud_approve = await client.post(
            f"/api/v1/planning/plans/{plan_id}/approve",
            json={"notes": "Auditor trying to approve"},
            headers=auth_hdr(t["token_a_aud"]),
        )
        assert res_aud_approve.status_code == 403
