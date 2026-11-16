import uuid
from typing import Optional, Dict, Any
from datetime import datetime, timezone, timedelta
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy import select, and_

from app.main import app
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from app.models.scan import Scan
from app.models.scope_safety import ApplicationScopePolicy
from app.models.vulnerability import Vulnerability, Evidence
from shared.enums.common import (
    HttpMethod,
    UserRole,
    SecurityTestStatus,
    SafetyClassification,
    VulnerabilitySeverity,
    ScanStatus,
    EndpointRiskLevel,
)
from app.core.config import settings
from tests.conftest import TestingSessionLocal
import jwt
from execution.http_runner import ControlledHttpResponse
from checks.authorization.access_probe import AccessDecision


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


class MockDifferentialRunner:
    """Mock ControlledHttpRunner returning predictable differential responses."""

    def __init__(
        self,
        baseline_body: Optional[str] = None,
        control_status: int = 401,
        attack_body: Optional[str] = None,
        attack_status: int = 200,
        valid_owner_token: str = "Bearer synthetic_test_token_owner_a",
        valid_attacker_token: str = "Bearer synthetic_test_token_peer_b",
    ):
        self.baseline_body = baseline_body or '{"id": "101", "name": "Alice", "role": "user"}'
        self.control_status = control_status
        self.attack_body = attack_body or '{"id": "101", "name": "Alice", "role": "user"}'
        self.attack_status = attack_status
        self.valid_owner_token = valid_owner_token
        self.valid_attacker_token = valid_attacker_token

    async def execute_request(self, method: str, url: str, headers=None, body=None, timeout_seconds=10.0, **kwargs):
        hdrs = headers or {}
        auth = hdrs.get("Authorization") or hdrs.get("authorization")

        # 1. Exact match for valid attacker identity
        if auth == self.valid_attacker_token:
            return ControlledHttpResponse(
                status_code=self.attack_status,
                headers={"Content-Type": "application/json"},
                body=self.attack_body,
                elapsed_ms=18.0,
                request_dump=f"{method} {url}",
                response_dump=f"HTTP {self.attack_status}",
            )

        # 2. Exact match for valid owner identity
        if auth == self.valid_owner_token:
            return ControlledHttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body=self.baseline_body,
                elapsed_ms=15.0,
                request_dump=f"{method} {url}",
                response_dump="HTTP 200",
            )

        # 3. Everything else: missing, corrupted (e.g. token + 'x'), expired, malformed, or unauthorized -> 401
        return ControlledHttpResponse(
            status_code=self.control_status,
            headers={"Content-Type": "application/json"},
            body='{"detail": "Unauthorized"}',
            elapsed_ms=12.5,
            request_dump=f"{method} {url}",
            response_dump=f"HTTP {self.control_status}",
        )


@pytest.fixture
async def setup_lab_data():
    async with TestingSessionLocal() as db:
        org_a = Organization(id=uuid.uuid4(), name="Org Lab Alpha", slug=f"org-lab-a-{uuid.uuid4().hex[:6]}")
        org_b = Organization(id=uuid.uuid4(), name="Org Lab Beta", slug=f"org-lab-b-{uuid.uuid4().hex[:6]}")
        db.add_all([org_a, org_b])
        await db.flush()

        user_sec = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"sec_lab_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Lab Engineer",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        user_aud = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"aud_lab_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Lab Auditor",
            hashed_password="pw",
            role=UserRole.AUDITOR,
        )
        user_b = User(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            email=f"sec_beta_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Beta Engineer",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        db.add_all([user_sec, user_aud, user_b])
        await db.flush()

        app_a = Application(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            name="Lab Target App",
            target_url="https://lab.internal.local",
            risk_score=50.0,
            status="ACTIVE",
        )
        db.add(app_a)
        await db.flush()

        env_stage = ApplicationEnvironment(
            id=uuid.uuid4(),
            application_id=app_a.id,
            name="Staging",
            base_url="https://staging.lab.internal.local",
            env_type="staging",
        )
        db.add(env_stage)
        await db.flush()

        now = datetime.now(timezone.utc)
        policy_a = ApplicationScopePolicy(
            organization_id=org_a.id,
            application_id=app_a.id,
            target_domain="staging.lab.internal.local",
            base_url="https://staging.lab.internal.local",
            permitted_paths=["/*"],
            excluded_paths=[],
            allowed_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
            scope_status="ACTIVE",
            authorization_status="AUTHORIZED",
            rate_limit_rps=60,
            max_concurrency=2,
            allow_destructive=False,
            valid_until=now + timedelta(days=30),
        )
        db.add(policy_a)
        await db.flush()

        # Create scan for foreign key compliance
        scan_a = Scan(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            status=ScanStatus.COMPLETED,
        )
        db.add(scan_a)
        await db.flush()

        # Read-only endpoint for BOLA
        ep_read = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_stage.id,
            path="/api/v1/users/101",
            normalized_path="/api/v1/users/{user_id}",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.HIGH,
            confidence_score=0.9,
        )
        # Stateful endpoint (POST)
        ep_stateful = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            environment_id=env_stage.id,
            path="/api/v1/users/101/roles",
            normalized_path="/api/v1/users/{user_id}/roles",
            method=HttpMethod.POST,
            auth_required=True,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.CRITICAL,
            confidence_score=0.95,
        )
        db.add_all([ep_read, ep_stateful])
        await db.flush()

        # Draft Plan
        plan_draft = AttackPlan(
            id=uuid.uuid4(),
            scan_id=scan_a.id,
            application_id=app_a.id,
            status="DRAFT",
            scenarios=[],
        )
        # Approved Plan
        plan_approved = AttackPlan(
            id=uuid.uuid4(),
            scan_id=scan_a.id,
            application_id=app_a.id,
            status="APPROVED",
            scenarios=[],
        )
        db.add_all([plan_draft, plan_approved])
        await db.flush()

        # Security Test 1: On draft plan
        test_draft = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan_draft.id,
            endpoint_id=ep_read.id,
            test_category="BOLA",
            test_parameters={"category": "BOLA", "synthetic_probe": True},
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.PENDING,
        )
        # Security Test 2: On approved plan (read-only)
        test_approved_read = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan_approved.id,
            endpoint_id=ep_read.id,
            test_category="BOLA",
            test_parameters={
                "category": "BOLA",
                "synthetic_probe": True,
                "target_identifier": "101",
            },
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.PENDING,
        )
        # Security Test 3: On approved plan (stateful POST)
        test_approved_stateful = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan_approved.id,
            endpoint_id=ep_stateful.id,
            test_category="BFLA",
            test_parameters={"category": "BFLA", "synthetic_probe": True},
            safety_classification=SafetyClassification.STATE_MODIFYING,
            status=SecurityTestStatus.PENDING,
        )
        db.add_all([test_draft, test_approved_read, test_approved_stateful])
        await db.commit()

        return {
            "org_a": org_a,
            "org_b": org_b,
            "user_sec": user_sec,
            "user_aud": user_aud,
            "user_b": user_b,
            "app_a": app_a,
            "ep_read": ep_read,
            "ep_stateful": ep_stateful,
            "plan_draft": plan_draft,
            "plan_approved": plan_approved,
            "test_draft": test_draft,
            "test_approved_read": test_approved_read,
            "test_approved_stateful": test_approved_stateful,
        }


@pytest.mark.asyncio
async def test_01_draft_plan_rejected_for_experiment_execution(setup_lab_data):
    data = setup_lab_data
    token = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            f"/api/v1/counterfactual/experiments/{data['test_draft'].id}/run",
            headers=auth_hdr(token),
            json={"dry_run": False},
        )
        # Must be rejected because plan is DRAFT
        assert res.status_code == 400
        assert "APPROVED" in res.json()["detail"]


@pytest.mark.asyncio
async def test_02_cross_tenant_isolation_enforced(setup_lab_data):
    data = setup_lab_data
    token_b = create_token(data["user_b"].id, data["org_b"].id, UserRole.SECURITY_ENGINEER)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # User B attempts to run experiment on Org A's test
        res_run = await client.post(
            f"/api/v1/counterfactual/experiments/{data['test_approved_read'].id}/run",
            headers=auth_hdr(token_b),
            json={"dry_run": False},
        )
        assert res_run.status_code == 404

        # User B attempts to read Org A's experiment
        res_get = await client.get(
            f"/api/v1/counterfactual/experiments/{data['test_approved_read'].id}",
            headers=auth_hdr(token_b),
        )
        assert res_get.status_code == 404


@pytest.mark.asyncio
async def test_03_stateful_without_verified_rollback_rejected(setup_lab_data):
    data = setup_lab_data
    token = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # POST experiment without confirmed rollback
        res = await client.post(
            f"/api/v1/counterfactual/experiments/{data['test_approved_stateful'].id}/run",
            headers=auth_hdr(token),
            json={"stateful_rollback_confirmed": False},
        )
        assert res.status_code == 400
        assert "rollback" in res.json()["detail"].lower()


@pytest.mark.asyncio
async def test_04_controlled_differential_experiment_execution(setup_lab_data, monkeypatch):
    data = setup_lab_data
    token = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)

    # Patch ControlledHttpRunner with MockDifferentialRunner to isolate network
    from app.features.counterfactual_lab import service as cf_service
    from app.features.counterfactual_lab.experiment_runner import ControlledExperimentRunner

    mock_runner = MockDifferentialRunner(
        baseline_body='{"id": "101", "name": "Alice"}',
        control_status=401,
        attack_body='{"id": "101", "name": "Alice"}',
        attack_status=200,
    )

    orig_init = ControlledExperimentRunner.__init__

    def patched_runner_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        self.runner = mock_runner

    monkeypatch.setattr(ControlledExperimentRunner, "__init__", patched_runner_init)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            f"/api/v1/counterfactual/experiments/{data['test_approved_read'].id}/run",
            headers=auth_hdr(token),
            json={"dry_run": False},
        )
        assert res.status_code == 200
        body = res.json()

        assert body["test_id"] == str(data["test_approved_read"].id)
        assert body["access_decision"] == AccessDecision.ACCESS_GRANTED.value, f"DETAIL: {body}"
        assert body["invariant_violated"] is True
        assert body["is_verified"] is True
        assert len(body["stages"]) == 3

        # Verify stages
        stage_names = [s["stage"] for s in body["stages"]]
        assert stage_names == ["BASELINE", "CONTROL", "ATTACK"]
        assert body["stages"][0]["status_code"] == 200
        assert body["stages"][1]["status_code"] == 401
        assert body["stages"][2]["status_code"] == 200

        # Check DB updates: Evidence and Vulnerability
        async with TestingSessionLocal() as db:
            ev_stmt = select(Evidence).where(Evidence.test_id == data["test_approved_read"].id)
            ev = (await db.execute(ev_stmt)).scalars().first()
            assert ev is not None
            assert ev.proof_data["access_decision"] == AccessDecision.ACCESS_GRANTED.value
            # Verify redacted headers in proof data
            proof_str = str(ev.proof_data)
            assert "synthetic-secret-token" not in proof_str

            vuln_stmt = select(Vulnerability).where(Vulnerability.endpoint_id == data["ep_read"].id)
            vuln = (await db.execute(vuln_stmt)).scalars().first()
            assert vuln is not None
            assert vuln.vulnerability_type == "BOLA"


@pytest.mark.asyncio
async def test_05_experiment_query_and_auditor_access(setup_lab_data):
    data = setup_lab_data
    token_aud = create_token(data["user_aud"].id, data["org_a"].id, UserRole.AUDITOR)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Auditor can view experiment
        res_get = await client.get(
            f"/api/v1/counterfactual/experiments/{data['test_approved_read'].id}",
            headers=auth_hdr(token_aud),
        )
        assert res_get.status_code == 200
        assert res_get.json()["test_id"] == str(data["test_approved_read"].id)

        # Auditor can list experiments
        res_list = await client.get(
            f"/api/v1/counterfactual/experiments?application_id={data['app_a'].id}",
            headers=auth_hdr(token_aud),
        )
        assert res_list.status_code == 200
        assert isinstance(res_list.json(), list)
        assert len(res_list.json()) >= 1
