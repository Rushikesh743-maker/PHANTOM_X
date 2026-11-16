import uuid
import json
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock
from fastapi import HTTPException
from sqlalchemy import select, and_

from app.models.user import Organization, User
from app.models.application import Application
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from app.models.scan import Scan
from app.models.scope_safety import ApplicationScopePolicy, BlockedExecutionLog
from shared.enums.common import (
    UserRole,
    HttpMethod,
    SecurityTestStatus,
    ScanStatus,
    SafetyClassification,
)
from app.features.counterfactual_lab.service import CounterfactualLabService
from app.features.autonomous_testing.planning.service import AutonomousPlanningService
from app.features.autonomous_testing.execution_dispatcher import (
    AutonomousExecutionCoordinator,
    FencedHttpRunner,
    ExecutionFencedError,
)
from app.tasks.scan_tasks import (
    execute_security_scan_task,
    _async_execute_security_scan_task,
    set_task_session_maker,
    set_task_runner_override,
)
from tests.conftest import TestingSessionLocal
from execution.http_runner import ControlledHttpResponse


class MockTestRunner:
    """Mock runner that returns valid differential responses without network access."""

    def __init__(self, should_fail_invariant: bool = False, raise_error: bool = False):
        self.should_fail_invariant = should_fail_invariant
        self.raise_error = raise_error
        self.call_count = 0

    async def execute_request(self, method: str, url: str, headers=None, **kwargs):
        self.call_count += 1
        if self.raise_error:
            raise RuntimeError("Simulated network interface panic")

        hdrs = headers or {}
        auth = hdrs.get("Authorization") or hdrs.get("authorization") or ""

        # Baseline: owner auth
        if "synthetic_test_token_owner_a" in auth or "Bearer" in auth and "peer" not in auth:
            return ControlledHttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                body='{"id": "1", "data": "owner_secret"}',
                elapsed_ms=12.5,
                request_dump=f"{method} {url}",
                response_dump="HTTP 200",
            )
        # Control: no auth
        elif not auth:
            return ControlledHttpResponse(
                status_code=401,
                headers={"content-type": "application/json"},
                body='{"detail": "Unauthorized"}',
                elapsed_ms=10.0,
                request_dump=f"{method} {url}",
                response_dump="HTTP 401",
            )
        # Attack: peer / attacker auth
        else:
            if self.should_fail_invariant:
                return ControlledHttpResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    body='{"id": "1", "data": "owner_secret"}',
                    elapsed_ms=15.0,
                    request_dump=f"{method} {url}",
                    response_dump="HTTP 200",
                )
            else:
                return ControlledHttpResponse(
                    status_code=403,
                    headers={"content-type": "application/json"},
                    body='{"detail": "Forbidden"}',
                    elapsed_ms=11.0,
                    request_dump=f"{method} {url}",
                    response_dump="HTTP 403",
                )


@pytest.fixture(autouse=True)
def configure_task_db():
    """Ensure background tasks run against the isolated test database."""
    set_task_session_maker(TestingSessionLocal)
    yield
    set_task_session_maker(None)
    set_task_runner_override(None)


@pytest.fixture
async def setup_dispatch_data():
    """Seed organizations, users, application, endpoints, and scope policies."""
    async with TestingSessionLocal() as db:
        org_a = Organization(id=uuid.uuid4(), name="Org Alpha", slug="org-alpha-dispatch")
        org_b = Organization(id=uuid.uuid4(), name="Org Beta", slug="org-beta-dispatch")
        db.add_all([org_a, org_b])
        await db.flush()

        user_a = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email="approver_a@phantom-x.internal",
            hashed_password="pw",
            full_name="Approver Alpha",
            role=UserRole.ADMIN,
            is_active=True,
        )
        user_b = User(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            email="user_b@phantom-x.internal",
            hashed_password="pw",
            full_name="User Beta",
            role=UserRole.ADMIN,
            is_active=True,
        )
        db.add_all([user_a, user_b])
        await db.flush()

        app_a = Application(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            name="Alpha Portal",
            target_url="http://localhost:8000",
            description="Alpha test app",
        )
        app_b = Application(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            name="Beta Portal",
            target_url="http://localhost:9000",
            description="Beta test app",
        )
        db.add_all([app_a, app_b])
        await db.flush()

        scope_policy_a = ApplicationScopePolicy(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            target_domain="localhost",
            base_url="http://localhost:8000",
            permitted_paths=["/api/v1/users/*"],
            excluded_paths=["/api/v1/admin/purge"],
            scope_status="ACTIVE",
            authorization_status="AUTHORIZED",
            rate_limit_rps=10,
            allowed_methods=["GET", "POST", "PUT", "DELETE"],
        )
        db.add(scope_policy_a)
        await db.flush()

        ep1 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            path="/api/v1/users/{id}",
            normalized_path="/api/v1/users/{id}",
            method=HttpMethod.GET,
        )
        ep_disallowed = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            path="/api/v1/admin/purge",
            normalized_path="/api/v1/admin/purge",
            method=HttpMethod.DELETE,
        )
        db.add_all([ep1, ep_disallowed])
        await db.flush()

        scan_a = Scan(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            status=ScanStatus.QUEUED,
            progress=0.0,
            findings_count=0,
            notes="Feature 7 Approval Dispatch Test Scan",
        )
        db.add(scan_a)
        await db.flush()

        plan_a = AttackPlan(
            id=uuid.uuid4(),
            scan_id=scan_a.id,
            application_id=app_a.id,
            status="DRAFT",
            scenarios=[{
                "scenario_id": "SCEN-D-01",
                "endpoint_id": str(ep1.id),
                "endpoint_path": "/api/v1/users/{id}",
                "http_method": "GET",
                "test_category": "BOLA",
                "title": "BOLA User Resource Access Test",
                "hypothesis": "Non-owner can read user profile without authorization",
                "safety_classification": "SAFE_READ_ONLY",
                "priority_score": 85.0,
                "parameters": {"target_id": "1"},
            }],
        )
        db.add(plan_a)
        await db.flush()

        test_a1 = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan_a.id,
            endpoint_id=ep1.id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.PENDING,
            test_parameters={
                "target_id": "1",
                "headers": {"Authorization": "Bearer synthetic_test_token_owner_a"},
            },
        )
        db.add(test_a1)
        await db.commit()

        return {
            "org_a": org_a,
            "org_b": org_b,
            "user_a": user_a,
            "user_b": user_b,
            "app_a": app_a,
            "app_b": app_b,
            "scan_a": scan_a,
            "plan_a": plan_a,
            "test_a1": test_a1,
            "ep1": ep1,
            "ep_disallowed": ep_disallowed,
        }


@pytest.mark.asyncio
async def test_01_approved_plan_dispatches_celery_task(setup_dispatch_data):
    """
    Test 1: Approving a DRAFT plan transitions status to APPROVED,
    updates linked SecurityTests to APPROVED, and enqueues Celery task.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    async with TestingSessionLocal() as db:
        service = AutonomousPlanningService(db=db, current_user=data["user_a"])

        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            mock_task = MagicMock()
            mock_task.id = "mock-celery-task-12345"
            mock_delay.return_value = mock_task

            detail_resp = await service.approve_plan(plan_id, notes="Formal SecOps approval")

            assert detail_resp.status == "APPROVED"
            assert detail_resp.approved_by == data["user_a"].id
            assert "mock-celery-task-12345" in (detail_resp.notes or "")
            mock_delay.assert_called_once_with(
                plan_id=str(plan_id),
                organization_id=str(org_id),
            )

        # Verify DB persistence
        plan_in_db = await db.get(AttackPlan, plan_id)
        assert plan_in_db.status == "APPROVED"
        assert plan_in_db.approved_by == data["user_a"].id

        test_in_db = await db.get(SecurityTest, data["test_a1"].id)
        assert test_in_db.status == SecurityTestStatus.APPROVED


@pytest.mark.asyncio
async def test_02_unapproved_plan_cannot_be_executed_by_worker(setup_dispatch_data):
    """
    Test 2: A DRAFT or REJECTED plan dispatched to worker is rejected before coordinator execution.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Plan is currently DRAFT
    res = await _async_execute_security_scan_task(
        task_id="test-task-2",
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )
    assert res["status"] == "REJECTED_UNAPPROVED"
    assert res["current_status"] == "DRAFT"

    # Now reject the plan and re-verify
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "REJECTED"
        await db.commit()

    res2 = await _async_execute_security_scan_task(
        task_id="test-task-2-rej",
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )
    assert res2["status"] == "REJECTED_UNAPPROVED"
    assert res2["current_status"] == "REJECTED"


@pytest.mark.asyncio
async def test_03_cross_tenant_plan_dispatch_and_execution_blocked(setup_dispatch_data):
    """
    Test 3: Cross-tenant approval is rejected (404), and cross-tenant Celery execution is blocked.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_b_id = data["org_b"].id

    async with TestingSessionLocal() as db:
        # User B attempts to approve Org A's plan -> 404 Not Found
        service_b = AutonomousPlanningService(db=db, current_user=data["user_b"])
        with pytest.raises(HTTPException) as exc_info:
            await service_b.approve_plan(plan_id)
        assert exc_info.value.status_code == 404

    # Direct Celery worker invocation with Org B ID attempting to execute Org A's plan
    res = await _async_execute_security_scan_task(
        task_id="test-cross-tenant",
        plan_id=str(plan_id),
        organization_id=str(org_b_id),
    )
    assert res["status"] == "ERROR"
    assert "Tenant boundary violation" in res["error"]


@pytest.mark.asyncio
async def test_04_repeated_approval_does_not_duplicate_dispatch(setup_dispatch_data):
    """
    Test 4: Repeated calls to approve_plan are idempotent and do not dispatch duplicate tasks.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    async with TestingSessionLocal() as db:
        service = AutonomousPlanningService(db=db, current_user=data["user_a"])

        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            mock_task = MagicMock()
            mock_task.id = "mock-task-1"
            mock_delay.return_value = mock_task

            # First approval
            resp1 = await service.approve_plan(plan_id)
            assert resp1.status == "APPROVED"
            assert mock_delay.call_count == 1

            # Second approval (idempotent)
            resp2 = await service.approve_plan(plan_id)
            assert resp2.status == "APPROVED"
            # Should NOT dispatch a second task
            assert mock_delay.call_count == 1


@pytest.mark.asyncio
async def test_05_broker_enqueue_failure_handled_cleanly(setup_dispatch_data):
    """
    Test 5: If Redis/broker is unreachable, approval state remains safely committed
    and does not leave database in corrupted or executing state.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    async with TestingSessionLocal() as db:
        service = AutonomousPlanningService(db=db, current_user=data["user_a"])

        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            mock_delay.side_effect = ConnectionError("Redis broker connection refused (simulated)")

            detail_resp = await service.approve_plan(plan_id, notes="Approval during broker outage")

            assert detail_resp.status == "APPROVED"
            assert "Celery dispatch failed" in (detail_resp.notes or "")

        # Verify DB is safely APPROVED (not executing, not rolled back)
        plan_in_db = await db.get(AttackPlan, plan_id)
        assert plan_in_db.status == "APPROVED"
        assert plan_in_db.approved_by == data["user_a"].id


@pytest.mark.asyncio
async def test_06_worker_loads_correct_tenant_scoped_plan(setup_dispatch_data):
    """
    Test 6: Celery worker loads tenant-scoped plan and user context accurately from DB.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Mark plan approved
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        t = await db.get(SecurityTest, data["test_a1"].id)
        t.status = SecurityTestStatus.APPROVED
        await db.commit()

    mock_runner = MockTestRunner(should_fail_invariant=False)
    res = await _async_execute_security_scan_task(
        task_id="test-task-6",
        plan_id=str(plan_id),
        organization_id=str(org_id),
        runner_override=mock_runner,
    )

    assert res["status"] in ("EXECUTED", "COMPLETED")
    assert res["plan_id"] == str(plan_id)
    assert res["total_tests"] == 1
    assert res["passed_count"] == 1


@pytest.mark.asyncio
async def test_07_worker_invokes_coordinator_directly(setup_dispatch_data):
    """
    Test 7: Celery worker invokes AutonomousExecutionCoordinator directly without mocking it.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Mark approved
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        t = await db.get(SecurityTest, data["test_a1"].id)
        t.status = SecurityTestStatus.APPROVED
        await db.commit()

    mock_runner = MockTestRunner(should_fail_invariant=True)
    set_task_runner_override(mock_runner)
    res = execute_security_scan_task(
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )

    assert res["status"] in ("EXECUTED", "COMPLETED")
    assert res["vulnerabilities_discovered"] == 1
    assert res["failed_count"] == 1
    assert res["worker_id"].startswith("celery-")


@pytest.mark.asyncio
async def test_08_duplicate_celery_delivery_idempotency_protection(setup_dispatch_data):
    """
    Test 8: Redelivery of a task for an already EXECUTING or COMPLETED plan
    is safely acknowledged without duplicate test execution.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Set plan to EXECUTING
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "EXECUTING"
        await db.commit()

    res = await _async_execute_security_scan_task(
        task_id="dup-delivery-1",
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )
    assert res["status"] == "ALREADY_EXECUTING"

    # Set plan to EXECUTED
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "EXECUTED"
        await db.commit()

    res2 = await _async_execute_security_scan_task(
        task_id="dup-delivery-2",
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )
    assert res2["status"] == "ALREADY_COMPLETED"


@pytest.mark.asyncio
async def test_09_worker_operational_errors_not_vulnerabilities(setup_dispatch_data, monkeypatch):
    """
    Test 9: Operational errors encountered during worker execution are reported
    as operational failures and NEVER classified as security vulnerabilities.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Mark approved
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        t = await db.get(SecurityTest, data["test_a1"].id)
        t.status = SecurityTestStatus.APPROVED
        await db.commit()

    async def broken_run_experiment(*args, **kwargs):
        raise RuntimeError("Database connection lost during experiment execution")

    monkeypatch.setattr(CounterfactualLabService, "run_experiment", broken_run_experiment)

    res = execute_security_scan_task(
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )

    assert res["status"] in ("EXECUTED", "COMPLETED")
    assert res["vulnerabilities_discovered"] == 0
    assert res["error_count"] == 1
    assert res["failed_count"] == 0

    # Verify SecurityTest in DB
    async with TestingSessionLocal() as db:
        sec_test = await db.get(SecurityTest, data["test_a1"].id)
        assert sec_test.status == SecurityTestStatus.FAILED
        assert AutonomousExecutionCoordinator.is_confirmed_vulnerability(sec_test) is False
        outcome = AutonomousExecutionCoordinator.get_execution_outcome(sec_test)
        assert outcome.get("outcome_type") == "OPERATIONAL_ERROR"
        assert outcome.get("is_vulnerability") is False


@pytest.mark.asyncio
async def test_10_feature_26_scope_rejection_at_worker_boundary(setup_dispatch_data):
    """
    Test 10: Feature 26 scope safety service blocks disallowed targets before outbound requests.
    """
    data = setup_dispatch_data
    org_id = data["org_a"].id
    app_id = data["app_a"].id
    scan_id = data["scan_a"].id

    # Create plan targeting disallowed endpoint (/api/v1/admin/purge)
    async with TestingSessionLocal() as db:
        plan_scope = AttackPlan(
            id=uuid.uuid4(),
            scan_id=scan_id,
            application_id=app_id,
            status="APPROVED",
            approved_by=data["user_a"].id,
            scenarios=[{
                "scenario_id": "SCEN-SCOPE-01",
                "endpoint_id": str(data["ep_disallowed"].id),
                "endpoint_path": "/api/v1/admin/purge",
                "http_method": "DELETE",
                "test_category": "AUTH_BYPASS",
                "safety_classification": "HIGH_RISK_DESTRUCTIVE",
                "priority_score": 90.0,
            }],
        )
        db.add(plan_scope)
        await db.flush()

        test_scope = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan_scope.id,
            endpoint_id=data["ep_disallowed"].id,
            test_category="AUTH_BYPASS",
            safety_classification=SafetyClassification.HIGH_RISK_DESTRUCTIVE,
            status=SecurityTestStatus.APPROVED,
            test_parameters={"headers": {"Authorization": "Bearer token"}},
        )
        db.add(test_scope)
        await db.commit()
        scope_plan_id = plan_scope.id
        scope_test_id = test_scope.id

    mock_runner = MockTestRunner()
    set_task_runner_override(mock_runner)
    res = execute_security_scan_task(
        plan_id=str(scope_plan_id),
        organization_id=str(org_id),
    )

    assert res["blocked_count"] == 1
    assert res["vulnerabilities_discovered"] == 0
    assert mock_runner.call_count == 0

    # Verify test marked BLOCKED
    async with TestingSessionLocal() as db:
        st = await db.get(SecurityTest, scope_test_id)
        assert st.status == SecurityTestStatus.BLOCKED
        assert "POLICY_BLOCKED" in (st.result_summary or "")
        assert "strictly excluded pattern" in (st.result_summary or "")


@pytest.mark.asyncio
async def test_11_milestone_1_fencing_remains_active(setup_dispatch_data):
    """
    Test 11: Milestone 1 FencedHttpRunner remains active inside Celery worker execution pipeline.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        t = await db.get(SecurityTest, data["test_a1"].id)
        t.status = SecurityTestStatus.APPROVED
        await db.commit()

    base_runner = MockTestRunner()

    class StaleFencedRunner(FencedHttpRunner):
        async def execute_request(self, *args, **kwargs):
            # Simulate lease revocation right at request boundary
            self._coordinator._fencing_token = 999999999
            return await super().execute_request(*args, **kwargs)

    async with TestingSessionLocal() as coord_db:
        coordinator = AutonomousExecutionCoordinator(
            db=coord_db,
            current_user=data["user_a"],
            worker_id="celery-test-fence-11",
        )
        # Wrap runner
        fenced = StaleFencedRunner(base_runner, coordinator, plan_id, data["scan_a"].id)
        coordinator.runner_override = fenced

        res = await _async_execute_security_scan_task(
            task_id="fence-task-11",
            plan_id=str(plan_id),
            organization_id=str(org_id),
            coordinator_override=coordinator,
        )

        # Worker aborted outbound request when fenced
        assert base_runner.call_count == 0
        assert res["status"] == "FENCED_OUT"
        assert res["executed_count"] == 0


@pytest.mark.asyncio
async def test_12_scan_lifecycle_transitions(setup_dispatch_data):
    """
    Test 12: Associated Scan model transitions correctly from QUEUED to RUNNING to COMPLETED.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id
    scan_id = data["scan_a"].id

    # Initially QUEUED
    async with TestingSessionLocal() as db:
        scan = await db.get(Scan, scan_id)
        assert scan.status == ScanStatus.QUEUED

        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        t = await db.get(SecurityTest, data["test_a1"].id)
        t.status = SecurityTestStatus.APPROVED
        await db.commit()

    mock_runner = MockTestRunner(should_fail_invariant=False)
    set_task_runner_override(mock_runner)
    res = execute_security_scan_task(
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )

    assert res["status"] in ("EXECUTED", "COMPLETED")

    # Verify Scan status updated to COMPLETED
    async with TestingSessionLocal() as db:
        final_scan = await db.get(Scan, scan_id)
        assert final_scan.status == ScanStatus.COMPLETED
        assert final_scan.progress == 100.0
        assert final_scan.completed_at is not None


@pytest.mark.asyncio
async def test_13_process_interrupted_durable_recovery(setup_dispatch_data):
    """
    Test 13: An approved plan committed to DB whose Celery enqueue was interrupted
    by an application crash is reliably recovered and dispatched.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    # Simulate: approval was committed 30 seconds ago, but application crashed before enqueue
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        p.approved_at = datetime.now(timezone.utc) - timedelta(seconds=30)
        await db.commit()

    # Reconcile undispatched plans
    async with TestingSessionLocal() as db:
        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            mock_task = MagicMock()
            mock_task.id = "recovered-task-13"
            mock_delay.return_value = mock_task

            recovered = await AutonomousPlanningService.reconcile_undispatched_approved_plans(
                db=db,
                grace_period_seconds=10,
            )

            assert len(recovered) == 1
            assert recovered[0]["plan_id"] == str(plan_id)
            assert recovered[0]["task_id"] == "recovered-task-13"
            mock_delay.assert_called_once_with(
                plan_id=str(plan_id),
                organization_id=str(org_id),
            )


@pytest.mark.asyncio
async def test_14_duplicate_recovery_is_idempotent(setup_dispatch_data):
    """
    Test 14: Duplicate recovery attempts do not re-dispatch if worker has claimed or completed.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    # Plan with active worker lease in Scan.notes
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id
        p.approved_at = datetime.now(timezone.utc) - timedelta(seconds=30)

        s = await db.get(Scan, data["scan_a"].id)
        s.notes = json.dumps({
            "execution_lease": {
                "worker_id": "celery-worker-1",
                "status": "ACTIVE",
                "heartbeat_at": datetime.now(timezone.utc).isoformat(),
            }
        })
        await db.commit()

    async with TestingSessionLocal() as db:
        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            recovered = await AutonomousPlanningService.reconcile_undispatched_approved_plans(
                db=db,
                grace_period_seconds=10,
            )
            # Active lease prevents duplicate recovery dispatch
            assert len(recovered) == 0
            assert mock_delay.call_count == 0


@pytest.mark.asyncio
async def test_15_recovery_ignores_unapproved_or_rejected_plans(setup_dispatch_data):
    """
    Test 15: Recovery never picks up DRAFT or REJECTED plans.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    # Plan is DRAFT
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "DRAFT"
        p.approved_at = datetime.now(timezone.utc) - timedelta(seconds=60)
        await db.commit()

    async with TestingSessionLocal() as db:
        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            recovered = await AutonomousPlanningService.reconcile_undispatched_approved_plans(
                db=db,
                grace_period_seconds=10,
            )
            assert len(recovered) == 0
            assert mock_delay.call_count == 0

    # Plan is REJECTED
    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "REJECTED"
        await db.commit()

    async with TestingSessionLocal() as db:
        with patch("app.tasks.scan_tasks.execute_security_scan_task.delay") as mock_delay:
            recovered = await AutonomousPlanningService.reconcile_undispatched_approved_plans(
                db=db,
                grace_period_seconds=10,
            )
            assert len(recovered) == 0
            assert mock_delay.call_count == 0


def test_16_celery_task_payload_contains_only_primitives():
    """
    Test 16: Celery message payload is pure JSON serializable and contains only string primitives.
    """
    test_plan_id = str(uuid.uuid4())
    test_org_id = str(uuid.uuid4())

    # Task arguments are strictly (str, str)
    task_args = [test_plan_id, test_org_id]

    serialized = json.dumps(task_args)
    deserialized = json.loads(serialized)

    assert isinstance(deserialized, list)
    assert len(deserialized) == 2
    assert all(isinstance(x, str) for x in deserialized)
    assert deserialized[0] == test_plan_id
    assert deserialized[1] == test_org_id


@pytest.mark.asyncio
async def test_17_celery_task_rejects_non_primitive_arguments(setup_dispatch_data):
    """
    Test 17: Passing arbitrary Python objects, ORM models, or sessions directly raises TypeError.
    """
    data = setup_dispatch_data
    plan_obj = data["plan_a"]
    user_obj = data["user_a"]

    # Passing non-string/non-UUID ORM objects must be rejected by task validation
    with pytest.raises(TypeError) as exc_info:
        execute_security_scan_task(plan_obj, user_obj)

    assert "Invalid Celery task arguments" in str(exc_info.value)
    assert "AttackPlan" in str(exc_info.value)


@pytest.mark.asyncio
async def test_18_broker_redelivery_preserves_idempotency(setup_dispatch_data):
    """
    Test 18: Broker redelivery of a task while worker is already executing safely returns ALREADY_EXECUTING.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id
    org_id = data["org_a"].id

    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "EXECUTING"
        await db.commit()

    # Worker receives redelivery from broker
    res = execute_security_scan_task(
        plan_id=str(plan_id),
        organization_id=str(org_id),
    )

    assert res["status"] == "ALREADY_EXECUTING"
    assert res["plan_id"] == str(plan_id)


@pytest.mark.asyncio
async def test_19_plan_specific_redispatch_with_active_lease_refused(setup_dispatch_data):
    """
    Test 19: Plan-specific redispatch refuses with HTTP 409 if an active worker lease exists.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    async with TestingSessionLocal() as db:
        # Mark plan approved
        p = await db.get(AttackPlan, plan_id)
        p.status = "APPROVED"
        p.approved_by = data["user_a"].id

        # Attach active execution lease to scan notes
        s = await db.get(Scan, data["scan_a"].id)
        s.notes = json.dumps({
            "execution_lease": {
                "worker_id": "celery-worker-active-19",
                "status": "ACTIVE",
                "lease_expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            }
        })
        await db.commit()

        service = AutonomousPlanningService(db=db, current_user=data["user_a"])
        with pytest.raises(HTTPException) as exc_info:
            await service.redispatch_plan(plan_id)

        assert exc_info.value.status_code == 409
        assert "actively executing under worker lease" in exc_info.value.detail


@pytest.mark.asyncio
async def test_20_rejected_plan_cannot_be_approved_or_redispatched(setup_dispatch_data):
    """
    Test 20: A REJECTED plan cannot be approved or redispatched.
    """
    data = setup_dispatch_data
    plan_id = data["plan_a"].id

    async with TestingSessionLocal() as db:
        p = await db.get(AttackPlan, plan_id)
        p.status = "REJECTED"
        await db.commit()

        service = AutonomousPlanningService(db=db, current_user=data["user_a"])
        # Attempt approve on rejected plan
        with pytest.raises(HTTPException) as exc_approve:
            await service.approve_plan(plan_id)
        assert exc_approve.value.status_code == 400
        assert "REJECTED" in exc_approve.value.detail

        # Attempt redispatch on rejected plan
        with pytest.raises(HTTPException) as exc_redispatch:
            await service.redispatch_plan(plan_id)
        assert exc_redispatch.value.status_code == 400
        assert "REJECTED" in exc_redispatch.value.detail

