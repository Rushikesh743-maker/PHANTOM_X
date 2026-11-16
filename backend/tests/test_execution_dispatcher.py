import uuid
import json
import pytest
from datetime import datetime, timezone, timedelta
from fastapi import HTTPException
from sqlalchemy import select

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
from app.features.autonomous_testing.execution_dispatcher import (
    AutonomousExecutionCoordinator,
    FencedHttpRunner,
    ExecutionFencedError,
)
from app.features.counterfactual_lab.service import CounterfactualLabService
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
                # Vulnerability: attacker accesses owner's resource with 200 OK!
                return ControlledHttpResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    body='{"id": "1", "data": "owner_secret"}',
                    elapsed_ms=15.0,
                    request_dump=f"{method} {url}",
                    response_dump="HTTP 200",
                )
            else:
                # Secure: access denied to attacker
                return ControlledHttpResponse(
                    status_code=403,
                    headers={"content-type": "application/json"},
                    body='{"detail": "Forbidden"}',
                    elapsed_ms=11.0,
                    request_dump=f"{method} {url}",
                    response_dump="HTTP 403",
                )


@pytest.fixture
async def setup_coordinator_data():
    """Seed base organization, users, and authorized scope policy."""
    async with TestingSessionLocal() as db:
        org_a = Organization(id=uuid.uuid4(), name="Org Alpha", slug="org-alpha")
        org_b = Organization(id=uuid.uuid4(), name="Org Beta", slug="org-beta")
        db.add_all([org_a, org_b])
        await db.flush()

        user_a = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email="engineer.a@example.com",
            full_name="Engineer A",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        user_b = User(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            email="engineer.b@example.com",
            full_name="Engineer B",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        db.add_all([user_a, user_b])
        await db.flush()

        app = Application(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            name="Alpha Portal",
            target_url="http://localhost:8000",
            description="Alpha test app",
        )
        db.add(app)
        await db.flush()

        # Authorize scope for Alpha application
        scope = ApplicationScopePolicy(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app.id,
            target_domain="localhost",
            base_url="http://localhost:8000",
            permitted_paths=["/*"],
            excluded_paths=[],
            scope_status="ACTIVE",
            authorization_status="AUTHORIZED",
            rate_limit_rps=10,
            allowed_methods=["GET", "POST", "PUT", "DELETE"],
        )
        db.add(scope)
        await db.flush()

        endpoint = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app.id,
            path="/api/v1/users/{id}",
            normalized_path="/api/v1/users/{id}",
            method=HttpMethod.GET,
        )
        db.add(endpoint)
        await db.flush()

        scan = Scan(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app.id,
            status=ScanStatus.QUEUED,
            progress=0.0,
            findings_count=0,
        )
        db.add(scan)
        await db.flush()

        await db.commit()

        return {
            "org_a": org_a,
            "org_b": org_b,
            "user_a": user_a,
            "user_b": user_b,
            "app": app,
            "endpoint": endpoint,
            "scan": scan,
        }


@pytest.mark.asyncio
async def test_01_approved_plan_executes_successfully(setup_coordinator_data):
    """Verify that an approved plan is executed and transitions cleanly to EXECUTED."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner(should_fail_invariant=False)

    async with TestingSessionLocal() as db:
        # Create approved plan with one approved test
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            approved_by=data["user_a"].id,
            approved_at=datetime.now(timezone.utc),
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        sec_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={"ignore_fields": ["timestamp"]},
        )
        db.add(sec_test)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            runner_override=mock_runner,
        )

        summary = await coordinator.execute_plan(plan.id)

        assert summary.plan_id == plan.id
        assert summary.plan_status == "EXECUTED"
        assert summary.total_tests == 1
        assert summary.executed_count == 1
        assert summary.passed_count == 1
        assert summary.failed_count == 0
        assert summary.blocked_count == 0
        assert summary.error_count == 0

        # Verify DB states
        refreshed_plan = (await db.execute(select(AttackPlan).where(AttackPlan.id == plan.id))).scalar_one()
        assert refreshed_plan.status == "EXECUTED"

        refreshed_test = (await db.execute(select(SecurityTest).where(SecurityTest.id == sec_test.id))).scalar_one()
        assert refreshed_test.status == SecurityTestStatus.PASSED

        refreshed_scan = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        assert refreshed_scan.status == ScanStatus.COMPLETED
        assert refreshed_scan.progress == 100.0


@pytest.mark.asyncio
async def test_02_draft_plan_rejected(setup_coordinator_data):
    """Verify that an unapproved DRAFT plan cannot be executed."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="DRAFT",
            scenarios=[],
        )
        db.add(plan)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(db=db, current_user=data["user_a"])

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.execute_plan(plan.id)
        assert exc_info.value.status_code == 400
        assert "DRAFT" in exc_info.value.detail


@pytest.mark.asyncio
async def test_03_rejected_plan_rejected(setup_coordinator_data):
    """Verify that a REJECTED plan cannot be executed."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="REJECTED",
            scenarios=[],
        )
        db.add(plan)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(db=db, current_user=data["user_a"])

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.execute_plan(plan.id)
        assert exc_info.value.status_code == 400
        assert "REJECTED" in exc_info.value.detail


@pytest.mark.asyncio
async def test_04_cross_tenant_plan_rejected(setup_coordinator_data):
    """Verify that a user from Org B cannot execute an AttackPlan belonging to Org A."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.commit()

        # User B belongs to Org B
        coordinator = AutonomousExecutionCoordinator(db=db, current_user=data["user_b"])

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.execute_plan(plan.id)
        assert exc_info.value.status_code == 404


@pytest.mark.asyncio
async def test_05_duplicate_execution_protection(setup_coordinator_data):
    """Verify that an already executing or completed plan cannot be executed twice."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        # Case A: Plan currently EXECUTING
        plan_executing = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan_executing)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(db=db, current_user=data["user_a"])

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.execute_plan(plan_executing.id)
        assert exc_info.value.status_code == 409

        # Case B: Plan already EXECUTED
        plan_done = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTED",
            scenarios=[],
        )
        db.add(plan_done)
        await db.commit()

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.execute_plan(plan_done.id)
        assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_06_out_of_scope_test_is_blocked(setup_coordinator_data):
    """Verify that an out-of-scope test is marked BLOCKED without calling the execution runner."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner()

    async with TestingSessionLocal() as db:
        # Create an application targeting an external out-of-scope host
        app_external = Application(
            id=uuid.uuid4(),
            organization_id=data["org_a"].id,
            name="External Target",
            target_url="http://unauthorized-external-domain.com",
            description="External app",
        )
        db.add(app_external)
        await db.flush()

        endpoint_ext = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=data["org_a"].id,
            application_id=app_external.id,
            path="/api/secret",
            normalized_path="/api/secret",
            method=HttpMethod.GET,
        )
        db.add(endpoint_ext)
        await db.flush()

        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=app_external.id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        sec_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=endpoint_ext.id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add(sec_test)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            runner_override=mock_runner,
        )

        summary = await coordinator.execute_plan(plan.id)

        assert summary.blocked_count == 1
        assert summary.executed_count == 0
        assert mock_runner.call_count == 0  # Execution runner was never invoked!

        refreshed_test = (await db.execute(select(SecurityTest).where(SecurityTest.id == sec_test.id))).scalar_one()
        assert refreshed_test.status == SecurityTestStatus.BLOCKED
        assert "POLICY_BLOCKED:" in refreshed_test.result_summary


@pytest.mark.asyncio
async def test_07_feature_8_vulnerability_discovery_flow(setup_coordinator_data):
    """Verify that an invariant violation results in FAILED test status and vulnerability record."""
    data = setup_coordinator_data
    # Runner will simulate access violation (status 200 on attack probe)
    mock_runner = MockTestRunner(should_fail_invariant=True)

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        sec_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add(sec_test)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            runner_override=mock_runner,
        )

        summary = await coordinator.execute_plan(plan.id)

        assert summary.executed_count == 1
        assert summary.failed_count == 1  # Invariant violated!
        assert summary.passed_count == 0
        assert summary.vulnerabilities_discovered >= 1

        detail = summary.details[0]
        assert detail.outcome_type == "VULNERABILITY_CONFIRMED"
        assert detail.is_vulnerability is True

        refreshed_test = (await db.execute(select(SecurityTest).where(SecurityTest.id == sec_test.id))).scalar_one()
        assert refreshed_test.status == SecurityTestStatus.FAILED
        assert "VULNERABILITY_CONFIRMED" in refreshed_test.result_summary
        assert refreshed_test.test_parameters["execution_outcome"]["outcome_type"] == "VULNERABILITY_CONFIRMED"
        assert refreshed_test.test_parameters["execution_outcome"]["is_vulnerability"] is True


@pytest.mark.asyncio
async def test_08_operational_error_handling(setup_coordinator_data, monkeypatch):
    """Verify that an operational error during test execution does not imply a vulnerability."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        sec_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add(sec_test)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
        )

        async def broken_run_experiment(*args, **kwargs):
            raise RuntimeError("Database connection lost during experiment")

        monkeypatch.setattr(
            CounterfactualLabService,
            "run_experiment",
            broken_run_experiment,
        )

        summary = await coordinator.execute_plan(plan.id)

        assert summary.error_count == 1
        assert summary.failed_count == 0  # No vulnerability findings!
        assert summary.vulnerabilities_discovered == 0
        assert summary.plan_status == "EXECUTED"

        detail = summary.details[0]
        assert detail.outcome_type == "OPERATIONAL_ERROR"
        assert detail.is_vulnerability is False

        refreshed_test = (await db.execute(select(SecurityTest).where(SecurityTest.id == sec_test.id))).scalar_one()
        assert refreshed_test.status == SecurityTestStatus.FAILED
        assert "OPERATIONAL_ERROR:" in refreshed_test.result_summary
        assert "No Vulnerability Confirmed" in refreshed_test.result_summary
        assert refreshed_test.test_parameters["execution_outcome"]["outcome_type"] == "OPERATIONAL_ERROR"
        assert refreshed_test.test_parameters["execution_outcome"]["is_vulnerability"] is False


@pytest.mark.asyncio
async def test_09_stuck_plan_recovery(setup_coordinator_data):
    """Verify that a plan stuck in EXECUTING can be safely recovered to FAILED without hanging."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        # One test was left running when worker crashed
        test_running = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.RUNNING,
            test_parameters={},
        )
        # One test was still waiting in approved status
        test_waiting = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="AUTH_BYPASS",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add_all([test_running, test_waiting])
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
        )

        recovery_res = await coordinator.recover_stuck_plan(plan.id)

        assert recovery_res["status"] == "FAILED"
        assert recovery_res["running_reconciled"] == 1
        assert recovery_res["skipped_tests"] == 1

        refreshed_plan = (await db.execute(select(AttackPlan).where(AttackPlan.id == plan.id))).scalar_one()
        assert refreshed_plan.status == "FAILED"

        refreshed_running = (await db.execute(select(SecurityTest).where(SecurityTest.id == test_running.id))).scalar_one()
        assert refreshed_running.status == SecurityTestStatus.FAILED
        assert "OPERATIONAL_ERROR:" in refreshed_running.result_summary
        assert refreshed_running.test_parameters["execution_outcome"]["outcome_type"] == "OPERATIONAL_ERROR"
        assert refreshed_running.test_parameters["execution_outcome"]["is_vulnerability"] is False

        refreshed_waiting = (await db.execute(select(SecurityTest).where(SecurityTest.id == test_waiting.id))).scalar_one()
        assert refreshed_waiting.status == SecurityTestStatus.SKIPPED
        assert "SKIPPED:" in refreshed_waiting.result_summary

        refreshed_scan = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        assert refreshed_scan.status == ScanStatus.FAILED


@pytest.mark.asyncio
async def test_10_dry_run_false_logs_blocked_execution(setup_coordinator_data):
    """Verify that when dry_run=False, blocked tests persist a BlockedExecutionLog row."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        # Create an external target application with an active scope policy that excludes admin paths
        app_external = Application(
            id=uuid.uuid4(),
            organization_id=data["org_a"].id,
            name="Blocked Target",
            target_url="http://authorized-corp.com",
            description="Scope blocked target",
        )
        db.add(app_external)
        await db.flush()

        scope = ApplicationScopePolicy(
            id=uuid.uuid4(),
            organization_id=data["org_a"].id,
            application_id=app_external.id,
            target_domain="authorized-corp.com",
            base_url="http://authorized-corp.com",
            permitted_paths=["/api/v1/*"],
            excluded_paths=["/api/admin/*"],
            scope_status="ACTIVE",
            authorization_status="AUTHORIZED",
            rate_limit_rps=10,
            allowed_methods=["GET"],
        )
        db.add(scope)
        await db.flush()

        endpoint = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=data["org_a"].id,
            application_id=app_external.id,
            path="/api/admin/delete",
            normalized_path="/api/admin/delete",
            method=HttpMethod.POST,
        )
        db.add(endpoint)
        await db.flush()

        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=app_external.id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        sec_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=endpoint.id,
            test_category="COMMAND_INJECTION",
            safety_classification=SafetyClassification.HIGH_RISK_DESTRUCTIVE,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add(sec_test)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
        )

        summary = await coordinator.execute_plan(plan.id)
        assert summary.blocked_count == 1

        # Verify BlockedExecutionLog was created because dry_run=False
        blocked_logs = list((await db.execute(
            select(BlockedExecutionLog).where(
                BlockedExecutionLog.application_id == app_external.id
            )
        )).scalars().all())

        assert len(blocked_logs) >= 1
        assert "authorized-corp.com" in blocked_logs[0].target_url


@pytest.mark.asyncio
async def test_11_active_worker_cannot_be_recovered(setup_coordinator_data):
    """Verify that a plan with an active, unexpired worker lease CANNOT be recovered."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        # Create an executing plan with an active worker lease
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        # Write active execution lease into scan.notes with 120s remaining
        now = datetime.now(timezone.utc)
        active_lease = {
            "worker_id": "active-worker-007",
            "fencing_token": 1001,
            "claimed_at": now.isoformat(),
            "heartbeat_at": now.isoformat(),
            "lease_timeout_seconds": 120,
            "lease_expires_at": (now + timedelta(seconds=120)).isoformat(),
            "status": "ACTIVE",
        }
        import json
        scan_record = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_record.notes = json.dumps({"execution_lease": active_lease})
        await db.commit()

        recovery_coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="supervisor-worker",
        )

        with pytest.raises(HTTPException) as exc_info:
            await recovery_coordinator.recover_stuck_plan(plan.id)
        assert exc_info.value.status_code == 409
        assert "active-worker-007" in exc_info.value.detail
        assert "Recovery is rejected while a worker is actively executing" in exc_info.value.detail

        # Plan must still be EXECUTING
        refreshed_plan = (await db.execute(select(AttackPlan).where(AttackPlan.id == plan.id))).scalar_one()
        assert refreshed_plan.status == "EXECUTING"


@pytest.mark.asyncio
async def test_12_expired_execution_recovered_safely(setup_coordinator_data):
    """Verify that an abandoned execution with an expired lease is safely recovered."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        # Write an expired lease (expired 30s ago)
        now = datetime.now(timezone.utc)
        expired_lease = {
            "worker_id": "dead-worker-999",
            "fencing_token": 500,
            "claimed_at": (now - timedelta(seconds=100)).isoformat(),
            "heartbeat_at": (now - timedelta(seconds=90)).isoformat(),
            "lease_timeout_seconds": 60,
            "lease_expires_at": (now - timedelta(seconds=30)).isoformat(),
            "status": "ACTIVE",
        }
        import json
        scan_record = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_record.notes = json.dumps({"execution_lease": expired_lease})

        test_running = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.RUNNING,
            test_parameters={},
        )
        test_waiting = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="AUTH_BYPASS",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add_all([test_running, test_waiting])
        await db.commit()

        recovery_coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="reaper-worker",
        )

        result = await recovery_coordinator.recover_stuck_plan(plan.id)
        assert result["status"] == "FAILED"
        assert result["previous_worker"] == "dead-worker-999"
        assert result["recovered_by"] == "reaper-worker"

        refreshed_plan = (await db.execute(select(AttackPlan).where(AttackPlan.id == plan.id))).scalar_one()
        assert refreshed_plan.status == "FAILED"

        refreshed_scan = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        assert refreshed_scan.status == ScanStatus.FAILED
        scan_notes_data = json.loads(refreshed_scan.notes)
        assert scan_notes_data["execution_lease"]["status"] == "REVOKED"


@pytest.mark.asyncio
async def test_13_stale_worker_fenced_out_cannot_continue(setup_coordinator_data):
    """Verify that a stale worker whose lease was revoked/fenced out immediately halts and cannot execute."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner()

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        test1 = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.APPROVED,
            test_parameters={},
        )
        db.add(test1)
        await db.commit()

        stale_worker = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            runner_override=mock_runner,
            worker_id="stale-worker-42",
        )

        # Worker claims plan and fencing token
        stale_worker._fencing_token = 12345
        # Simulate that recovery ran and revoked the plan and lease behind worker's back!
        plan.status = "FAILED"
        import json
        scan_record = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_record.notes = json.dumps({
            "execution_lease": {
                "worker_id": "recovery-worker",
                "fencing_token": 99999,  # New token!
                "status": "REVOKED",
            }
        })
        await db.commit()

        # Stale worker tries to execute verification / heartbeat
        is_valid = await stale_worker._verify_and_heartbeat_lease(plan.id, data["scan"].id)
        assert is_valid is False  # Fenced out!

        # When execute_plan is called, it detects the invalid status and aborts cleanly
        with pytest.raises(HTTPException) as exc_info:
            await stale_worker.execute_plan(plan.id)
        assert exc_info.value.status_code == 400
        assert "Only APPROVED plans can execute" in exc_info.value.detail
        assert mock_runner.call_count == 0  # No network requests made!


@pytest.mark.asyncio
async def test_14_duplicate_recovery_attempts_rejected(setup_coordinator_data):
    """Verify that duplicate recovery attempts on an already recovered plan are rejected with 400."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="FAILED",  # Already recovered!
            scenarios=[],
        )
        db.add(plan)
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
        )

        with pytest.raises(HTTPException) as exc_info:
            await coordinator.recover_stuck_plan(plan.id)
        assert exc_info.value.status_code == 400
        assert "is not currently in 'EXECUTING' status" in exc_info.value.detail


@pytest.mark.asyncio
async def test_15_operational_errors_distinguishable_by_downstream_consumers(setup_coordinator_data):
    """Verify that downstream consumers can programmatically distinguish operational errors from vulnerabilities."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="APPROVED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        # Operational failure test
        op_error_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.FAILED,
            result_summary="OPERATIONAL_ERROR: Timeout: Gateway timeout [No Vulnerability Confirmed]",
            test_parameters={"execution_outcome": {"outcome_type": "OPERATIONAL_ERROR", "is_vulnerability": False}},
        )

        # True confirmed vulnerability test
        vuln_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.FAILED,
            result_summary="VULNERABILITY_CONFIRMED: Decision=INCONCLUSIVE (Violated=True)",
            test_parameters={"execution_outcome": {"outcome_type": "VULNERABILITY_CONFIRMED", "is_vulnerability": True}},
        )
        db.add_all([op_error_test, vuln_test])
        await db.commit()

        # Verify through AutonomousExecutionCoordinator validator
        assert AutonomousExecutionCoordinator.is_confirmed_vulnerability(op_error_test) is False
        assert AutonomousExecutionCoordinator.is_confirmed_vulnerability(vuln_test) is True

        op_outcome = AutonomousExecutionCoordinator.get_execution_outcome(op_error_test)
        assert op_outcome["outcome_type"] == "OPERATIONAL_ERROR"
        assert op_outcome["is_vulnerability"] is False

        vuln_outcome = AutonomousExecutionCoordinator.get_execution_outcome(vuln_test)
        assert vuln_outcome["outcome_type"] == "VULNERABILITY_CONFIRMED"
        assert vuln_outcome["is_vulnerability"] is True


@pytest.mark.asyncio
async def test_16_fenced_http_runner_blocks_request_when_ownership_revoked(setup_coordinator_data):
    """Verify that FencedHttpRunner stops outbound network requests immediately at the HTTP boundary."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner()

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)

        # Setup active lease
        scan_rec = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_rec.status = ScanStatus.RUNNING
        scan_rec.notes = json.dumps({
            "execution_lease": {
                "worker_id": "test-worker-16",
                "fencing_token": 1000,
                "status": "ACTIVE",
            }
        })
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="test-worker-16",
        )
        coordinator._fencing_token = 1000

        fenced_runner = FencedHttpRunner(
            base_runner=mock_runner,
            coordinator=coordinator,
            plan_id=plan.id,
            scan_id=data["scan"].id,
        )

        # First request succeeds
        resp1 = await fenced_runner.execute_request(
            "GET",
            "https://api.example-target.local/items/1",
            headers={"Authorization": "Bearer synthetic_test_token_owner_a"},
        )
        assert resp1.status_code == 200
        assert mock_runner.call_count == 1

        # Now simulate revocation behind worker's back (e.g. recovery ran)
        scan_rec = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_rec.notes = json.dumps({
            "execution_lease": {
                "worker_id": "supervisor",
                "fencing_token": 2000,
                "status": "REVOKED",
            }
        })
        scan_rec.status = ScanStatus.FAILED
        await db.commit()

        # Second request must be BLOCKED before reaching mock_runner
        with pytest.raises(ExecutionFencedError):
            await fenced_runner.execute_request("GET", "https://api.example-target.local/items/2")
        assert mock_runner.call_count == 1  # Call count did NOT increase!


@pytest.mark.asyncio
async def test_17_long_running_test_renews_lease_at_request_boundary(setup_coordinator_data):
    """Verify that long-running tests renew their lease on every outbound request."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner()

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)

        now = datetime.now(timezone.utc)
        scan_rec = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_rec.status = ScanStatus.RUNNING
        scan_rec.notes = json.dumps({
            "execution_lease": {
                "worker_id": "worker-17",
                "fencing_token": 555,
                "claimed_at": now.isoformat(),
                "heartbeat_at": now.isoformat(),
                "lease_timeout_seconds": 10,
                "lease_expires_at": (now + timedelta(seconds=10)).isoformat(),
                "status": "ACTIVE",
            }
        })
        await db.commit()

        coordinator = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="worker-17",
            lease_timeout_seconds=30,  # Renew with 30s
        )
        coordinator._fencing_token = 555

        fenced_runner = FencedHttpRunner(
            base_runner=mock_runner,
            coordinator=coordinator,
            plan_id=plan.id,
            scan_id=data["scan"].id,
        )

        await fenced_runner.execute_request("GET", "https://api.example-target.local/test")

        # Verify lease was renewed
        refreshed_scan = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        lease = json.loads(refreshed_scan.notes)["execution_lease"]
        expires_at = datetime.fromisoformat(lease["lease_expires_at"])
        assert expires_at > now + timedelta(seconds=20)


@pytest.mark.asyncio
async def test_18_concurrent_heartbeat_and_recovery_cannot_overwrite_ownership(setup_coordinator_data):
    """Verify that optimistic CAS prevents heartbeat from overwriting recovery revocation in Scan.notes."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)

        scan_rec = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_rec.status = ScanStatus.RUNNING
        scan_rec.notes = json.dumps({
            "execution_lease": {
                "worker_id": "worker-18",
                "fencing_token": 1800,
                "status": "ACTIVE",
            }
        })
        await db.commit()

        worker = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="worker-18",
        )
        worker._fencing_token = 1800

        # Now simulate recovery running in a separate transaction and revoking the plan and scan
        async with TestingSessionLocal() as recovery_db:
            rec_plan = (await recovery_db.execute(select(AttackPlan).where(AttackPlan.id == plan.id))).scalar_one()
            rec_plan.status = "FAILED"
            rec_scan = (await recovery_db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
            rec_scan.status = ScanStatus.FAILED
            rec_scan.notes = json.dumps({
                "execution_lease": {
                    "worker_id": "recovery-agent",
                    "fencing_token": 9999,
                    "status": "REVOKED",
                }
            })
            await recovery_db.commit()

        # Worker attempts heartbeat with old token 1800
        heartbeat_success = await worker._verify_and_heartbeat_lease(plan.id, data["scan"].id)
        assert heartbeat_success is False

        # Expire session cache to read latest committed database state
        db.expire_all()

        # Verify Scan.notes STILL contains REVOKED with token 9999 (was NOT overwritten!)
        final_scan = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        final_lease = json.loads(final_scan.notes)["execution_lease"]
        assert final_lease["status"] == "REVOKED"
        assert final_lease["fencing_token"] == 9999
        assert final_lease["worker_id"] == "recovery-agent"


@pytest.mark.asyncio
async def test_19_forced_recovery_blocks_active_worker_network_execution(setup_coordinator_data):
    """Verify that force recovery immediately halts an active worker from sending any outbound HTTP requests."""
    data = setup_coordinator_data
    mock_runner = MockTestRunner()

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTING",
            scenarios=[],
        )
        db.add(plan)

        scan_rec = (await db.execute(select(Scan).where(Scan.id == data["scan"].id))).scalar_one()
        scan_rec.status = ScanStatus.RUNNING
        now = datetime.now(timezone.utc)
        scan_rec.notes = json.dumps({
            "execution_lease": {
                "worker_id": "worker-19",
                "fencing_token": 1900,
                "status": "ACTIVE",
                "lease_expires_at": (now + timedelta(seconds=120)).isoformat(),
            }
        })
        await db.commit()

        active_worker = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="worker-19",
        )
        active_worker._fencing_token = 1900

        fenced_runner = FencedHttpRunner(
            base_runner=mock_runner,
            coordinator=active_worker,
            plan_id=plan.id,
            scan_id=data["scan"].id,
        )

        # Supervisor forces recovery
        supervisor = AutonomousExecutionCoordinator(
            db=db,
            current_user=data["user_a"],
            worker_id="supervisor-reaper",
        )
        rec_res = await supervisor.recover_stuck_plan(plan.id, force=True)
        assert rec_res["status"] == "FAILED"

        # Active worker attempts to execute outbound request
        with pytest.raises(ExecutionFencedError):
            await fenced_runner.execute_request("POST", "https://api.example-target.local/action")

        assert mock_runner.call_count == 0  # Zero network requests sent!


@pytest.mark.asyncio
async def test_20_operational_errors_isolated_across_all_downstream_consumers(setup_coordinator_data):
    """Verify that an operationally failed SecurityTest does NOT become a finding in Features 9, 12, 20, 21, or 22."""
    data = setup_coordinator_data

    async with TestingSessionLocal() as db:
        plan = AttackPlan(
            id=uuid.uuid4(),
            application_id=data["app"].id,
            scan_id=data["scan"].id,
            status="EXECUTED",
            scenarios=[],
        )
        db.add(plan)
        await db.flush()

        # Operational failure test (NO Vulnerability row is created)
        op_error_test = SecurityTest(
            id=uuid.uuid4(),
            plan_id=plan.id,
            endpoint_id=data["endpoint"].id,
            test_category="BOLA",
            safety_classification=SafetyClassification.SAFE_READ_ONLY,
            status=SecurityTestStatus.FAILED,
            result_summary="OPERATIONAL_ERROR: ConnectionRefusedError: Connection refused [No Vulnerability Confirmed]",
            test_parameters={"execution_outcome": {"outcome_type": "OPERATIONAL_ERROR", "is_vulnerability": False}},
        )
        db.add(op_error_test)
        await db.commit()

        # Consumer 1: Feature 9 Attack Chain Intelligence
        from app.features.attack_chains.graph_builder import AttackGraphBuilder
        builder = AttackGraphBuilder(db=db, app_id=data["app"].id, scan_id=data["scan"].id)
        chains = await builder.build_candidate_chains(max_chains=10)
        # Confirmed vulnerability exploit chains must be 0
        verified_chains = [c for c in chains if c.get("is_verified") is True]
        assert len(verified_chains) == 0
        # No chain node must reference a vulnerability
        vuln_nodes = [n for c in chains for n in c["nodes"] if n.get("vulnerability_id") is not None]
        assert len(vuln_nodes) == 0

        # Consumer 2: Feature 12 Risk Scoring
        from app.features.risk_scoring.context_aggregator import RiskContextAggregator
        risk_ctx = await RiskContextAggregator.aggregate(
            db=db,
            application_id=data["app"].id,
            org_id=data["org_a"].id,
            scan_id=data["scan"].id,
        )
        assert risk_ctx is not None
        assert len(risk_ctx.vulnerabilities) == 0

        # Consumer 3: Feature 20 Time-Travel Regression
        from app.features.security_operations.time_travel.service import TimeTravelService
        tt_service = TimeTravelService(db)
        tt_overview = await tt_service.get_overview(
            org_id=data["org_a"].id,
        )
        assert tt_overview.regressions_detected == 0

        # Consumer 4: Feature 21 Vulnerability Reports
        from app.features.security_operations.vulnerability_reports.service import VulnerabilityReportService
        rep_res = await VulnerabilityReportService.list_reports(
            db=db,
            org_id=data["org_a"].id,
            application_id=data["app"].id,
        )
        assert rep_res.total == 0

        # Consumer 5: Feature 22 Security Dashboard
        from app.features.security_operations.security_dashboard.service import SecurityDashboardService
        overview = await SecurityDashboardService.get_security_overview(
            db=db,
            org_id=data["org_a"].id,
            application_id=data["app"].id,
        )
        assert overview.total_vulnerabilities == 0
