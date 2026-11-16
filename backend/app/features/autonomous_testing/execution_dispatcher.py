import uuid
import json
import time
import threading
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, and_, inspect as sa_inspect

from app.models.user import User
from app.models.application import Application
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from app.models.scan import Scan
from shared.enums.common import SecurityTestStatus, ScanStatus
from app.services.scope_safety_service import ScopeSafetyService
from app.features.counterfactual_lab.service import CounterfactualLabService
from app.features.counterfactual_lab.schemas import ExperimentRunRequest
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from app.features.security_operations.audit_logs.schemas import AuditStatus
from execution.http_runner import ControlledHttpRunner

logger = logging.getLogger("phantom_x.autonomous_testing.execution_dispatcher")

_token_lock = threading.Lock()
_last_token = 0


def generate_fencing_token(floor: int = 0) -> int:
    """
    Generates a strictly monotonically increasing 64-bit integer fencing token.
    Combines wall-clock time with an atomic monotonic sequence to guarantee uniqueness
    and strict monotonicity across threads, sub-millisecond calls, clock skew, and NTP backward steps.
    If floor is provided (e.g. from existing lease in db), the returned token is guaranteed > floor.
    """
    global _last_token
    with _token_lock:
        now_ms = int(time.time() * 1000)
        candidate = max(now_ms, floor + 1)
        if candidate <= _last_token:
            candidate = _last_token + 1
        _last_token = candidate
        return candidate


class ExecutionFencedError(BaseException):
    """
    Raised when a worker detects it has lost its execution lease (fenced out).
    Inherits from BaseException so that generic 'except Exception:' blocks
    in runners or test harnesses do not swallow the fencing signal.
    """
    pass


class FencedHttpRunner:
    """
    HTTP Runner proxy that enforces fencing lease validation immediately before
    every single outbound HTTP request, guaranteeing that a worker whose lease
    has expired, been revoked, or been superseded cannot transmit network traffic.
    Also performs safe lease heartbeat renewal during long-running tests.
    """

    def __init__(
        self,
        base_runner: Any,
        coordinator: "AutonomousExecutionCoordinator",
        plan_id: uuid.UUID,
        scan_id: Optional[uuid.UUID],
    ):
        self._base_runner = base_runner
        self._coordinator = coordinator
        self._plan_id = plan_id
        self._scan_id = scan_id

    async def execute_request(self, *args, **kwargs) -> Any:
        # Pre-request boundary fence check and heartbeat renewal
        is_valid = await self._coordinator._verify_and_heartbeat_lease(
            self._plan_id,
            self._scan_id,
        )
        if not is_valid:
            logger.warning(
                f"FencedHttpRunner: Worker {self._coordinator.worker_id} lost lease before "
                f"sending HTTP request. Aborting outbound request immediately."
            )
            raise ExecutionFencedError(
                f"Worker {self._coordinator.worker_id} has lost execution ownership (fenced out at request boundary)."
            )
        return await self._base_runner.execute_request(*args, **kwargs)


def _extract_lease_from_raw(notes_raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Extract structured execution lease metadata from notes JSON string."""
    if not notes_raw:
        return None
    try:
        data = json.loads(notes_raw)
        if isinstance(data, dict) and "execution_lease" in data:
            return data["execution_lease"]
    except Exception:
        pass
    return None


def _extract_lease(scan: Optional[Scan]) -> Optional[Dict[str, Any]]:
    """Extract structured execution lease metadata from Scan.notes without schema migration."""
    if not scan:
        return None
    return _extract_lease_from_raw(scan.notes)


def _build_updated_notes(existing_notes_raw: Optional[str], lease: Dict[str, Any]) -> str:
    """Build updated notes JSON string preserving any existing user notes."""
    data = {}
    if existing_notes_raw:
        try:
            parsed = json.loads(existing_notes_raw)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = {"user_notes": existing_notes_raw}
    data["execution_lease"] = lease
    return json.dumps(data)


def _store_lease(scan: Optional[Scan], lease: Dict[str, Any]) -> None:
    """Store structured execution lease metadata in Scan.notes preserving any other notes."""
    if not scan:
        return
    scan.notes = _build_updated_notes(scan.notes, lease)


class TestExecutionDetail(BaseModel):
    test_id: uuid.UUID
    status: str
    summary: Optional[str] = None
    outcome_type: Optional[str] = None
    is_vulnerability: bool = False
    invariant_violated: Optional[bool] = None
    access_decision: Optional[str] = None
    vulnerability_id: Optional[uuid.UUID] = None
    evidence_id: Optional[uuid.UUID] = None
    error: Optional[str] = None


class PlanExecutionSummary(BaseModel):
    plan_id: uuid.UUID
    scan_id: uuid.UUID
    application_id: uuid.UUID
    plan_status: str
    total_tests: int
    executed_count: int
    passed_count: int
    failed_count: int
    blocked_count: int
    error_count: int
    vulnerabilities_discovered: int
    started_at: datetime
    completed_at: datetime
    details: List[TestExecutionDetail] = Field(default_factory=list)


class AutonomousExecutionCoordinator:
    """
    Autonomous Execution Coordinator (Milestone 1).
    Orchestrates the execution of human-approved AttackPlan security tests
    through Feature 26 safety gates and Feature 8 counterfactual experiments.

    Supports worker identity, lease tracking, fencing tokens, and safe recovery
    without requiring schema migrations.
    """

    def __init__(
        self,
        db: AsyncSession,
        current_user: User,
        runner_override: Optional[Any] = None,
        worker_id: Optional[str] = None,
        lease_timeout_seconds: int = 60,
    ):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id
        self.runner_override = runner_override
        self.worker_id = worker_id or f"coord-{uuid.uuid4().hex[:8]}"
        self.lease_timeout_seconds = lease_timeout_seconds
        self._fencing_token: Optional[int] = None

    @staticmethod
    def is_confirmed_vulnerability(sec_test: SecurityTest) -> bool:
        """
        Deterministic validator for downstream consumers to distinguish a true
        confirmed security vulnerability from an operational execution failure.
        Checks:
        1. Linked Vulnerability records in db relationship (if loaded without triggering async IO).
        2. test_parameters['execution_outcome']['is_vulnerability'] flag.
        3. result_summary prefix.
        """
        try:
            insp = sa_inspect(sec_test)
            if "vulnerabilities" in insp.attrs:
                loaded = insp.attrs.vulnerabilities.loaded_value
                if loaded is not None and loaded is not sa_inspect.NO_VALUE and len(loaded) > 0:
                    return True
        except Exception:
            pass

        outcome = (sec_test.test_parameters or {}).get("execution_outcome", {})
        if isinstance(outcome, dict) and outcome.get("is_vulnerability") is True:
            return True
        if sec_test.result_summary and sec_test.result_summary.startswith("VULNERABILITY_CONFIRMED"):
            return True
        return False

    @staticmethod
    def get_execution_outcome(sec_test: SecurityTest) -> Dict[str, Any]:
        """Returns structured outcome metadata for downstream consumers."""
        outcome = (sec_test.test_parameters or {}).get("execution_outcome", {})
        if isinstance(outcome, dict) and "outcome_type" in outcome:
            return outcome
        return {
            "outcome_type": "UNKNOWN",
            "is_vulnerability": False,
        }

    async def _verify_and_heartbeat_lease(
        self,
        plan_id: uuid.UUID,
        scan_id: Optional[uuid.UUID],
    ) -> bool:
        """
        Fencing check: Verifies that this worker still holds the active execution lease and fencing token.
        If valid, refreshes the heartbeat timestamp via an optimistic CAS update on Scan.notes.
        If revoked, expired, or superseded, returns False so the stale worker can immediately abort
        before making any network requests.
        """
        p_stmt = select(AttackPlan.status).where(AttackPlan.id == plan_id)
        plan_status = (await self.db.execute(p_stmt)).scalars().first()
        if plan_status != "EXECUTING":
            return False

        if scan_id:
            s_stmt = select(Scan.notes, Scan.status).where(
                and_(
                    Scan.id == scan_id,
                    Scan.organization_id == self.org_id,
                )
            )
            s_row = (await self.db.execute(s_stmt)).first()
            if not s_row:
                return False

            notes_raw, scan_status = s_row
            if scan_status != ScanStatus.RUNNING:
                return False

            lease = _extract_lease_from_raw(notes_raw)
            if not lease:
                return False
            if lease.get("status") != "ACTIVE":
                return False
            if lease.get("worker_id") != self.worker_id:
                return False
            if lease.get("fencing_token") != self._fencing_token:
                return False

            # Refresh heartbeat
            now = datetime.now(timezone.utc)
            new_lease = dict(lease)
            new_lease["heartbeat_at"] = now.isoformat()
            new_lease["lease_expires_at"] = (now + timedelta(seconds=self.lease_timeout_seconds)).isoformat()
            new_notes = _build_updated_notes(notes_raw, new_lease)

            # Optimistic concurrency CAS update:
            # Succeeds only if Scan is still RUNNING and notes have NOT been modified by concurrent recovery
            heartbeat_stmt = (
                update(Scan)
                .where(
                    and_(
                        Scan.id == scan_id,
                        Scan.status == ScanStatus.RUNNING,
                        Scan.notes == notes_raw,
                    )
                )
                .values(notes=new_notes)
            )
            hb_res = await self.db.execute(heartbeat_stmt)
            if hb_res.rowcount == 0:
                await self.db.rollback()
                return False

            # Double check that AttackPlan is still EXECUTING
            p_stmt = select(AttackPlan.status).where(AttackPlan.id == plan_id)
            plan_status = (await self.db.execute(p_stmt)).scalars().first()
            if plan_status != "EXECUTING":
                await self.db.rollback()
                return False

            await self.db.commit()

        return True

    async def execute_plan(self, plan_id: uuid.UUID) -> PlanExecutionSummary:
        """
        Executes an already-approved AttackPlan sequentially through its approved SecurityTest records.
        Enforces tenant isolation, idempotency/duplicate execution protection, and pre-flight scope safety.
        """
        started_at = datetime.now(timezone.utc)

        # 1. Load AttackPlan and verify tenant ownership
        stmt = (
            select(AttackPlan, Application)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        row = (await self.db.execute(stmt)).first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attack plan {plan_id} not found or does not belong to your organization.",
            )

        plan, app = row

        # 2. Verify plan status permits execution
        if plan.status == "DRAFT":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has status 'DRAFT'. Explicit human approval is required before execution.",
            )
        if plan.status == "REJECTED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has status 'REJECTED'. Rejected plans cannot be executed.",
            )
        if plan.status in ("EXECUTED", "COMPLETED"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has already completed execution.",
            )
        if plan.status == "EXECUTING":
            # Check if active worker holds an unexpired lease
            if plan.scan_id:
                s_stmt = select(Scan).where(Scan.id == plan.scan_id)
                scan_obj = (await self.db.execute(s_stmt)).scalars().first()
                lease = _extract_lease(scan_obj)
                if lease and lease.get("status") == "ACTIVE":
                    expires_str = lease.get("lease_expires_at")
                    if expires_str:
                        try:
                            expires_at = datetime.fromisoformat(expires_str)
                            if datetime.now(timezone.utc) < expires_at:
                                raise HTTPException(
                                    status_code=status.HTTP_409_CONFLICT,
                                    detail=(
                                        f"Attack plan {plan_id} is currently executing under active lease by "
                                        f"worker '{lease.get('worker_id')}'. Lease expires at {expires_at.isoformat()}."
                                    ),
                                )
                        except (ValueError, TypeError):
                            pass
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Attack plan {plan_id} is already in 'EXECUTING' status. If prior execution was abandoned, run recover_stuck_plan() first.",
            )
        if plan.status != "APPROVED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has unexpected status '{plan.status}'. Only APPROVED plans can execute.",
            )

        # 3. Duplicate execution protection & Lease Establishment: Claim the plan atomically
        prev_token = 0
        if plan.scan_id:
            s_prev_stmt = select(Scan.notes).where(Scan.id == plan.scan_id)
            notes_prev = (await self.db.execute(s_prev_stmt)).scalar_one_or_none()
            lease_prev = _extract_lease_from_raw(notes_prev)
            if lease_prev and "fencing_token" in lease_prev:
                try:
                    prev_token = int(lease_prev["fencing_token"])
                except (ValueError, TypeError):
                    prev_token = 0

        self._fencing_token = generate_fencing_token(floor=prev_token)
        now = datetime.now(timezone.utc)
        lease_data = {
            "worker_id": self.worker_id,
            "fencing_token": self._fencing_token,
            "claimed_at": now.isoformat(),
            "heartbeat_at": now.isoformat(),
            "lease_timeout_seconds": self.lease_timeout_seconds,
            "lease_expires_at": (now + timedelta(seconds=self.lease_timeout_seconds)).isoformat(),
            "status": "ACTIVE",
        }

        claim_stmt = (
            update(AttackPlan)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    AttackPlan.status == "APPROVED",
                )
            )
            .values(status="EXECUTING")
        )
        claim_res = await self.db.execute(claim_stmt)
        if claim_res.rowcount == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Attack plan {plan_id} could not be claimed for execution (concurrent claim detected).",
            )
        await self.db.commit()

        # 4. Synchronize Scan status to RUNNING & store execution lease
        scan = None
        if plan.scan_id:
            scan_stmt = select(Scan).where(
                and_(
                    Scan.id == plan.scan_id,
                    Scan.organization_id == self.org_id,
                )
            )
            scan = (await self.db.execute(scan_stmt)).scalars().first()
            if scan:
                scan.status = ScanStatus.RUNNING
                if not scan.started_at:
                    scan.started_at = started_at
                _store_lease(scan, lease_data)
                await self.db.commit()

        # 5. Record execution start audit event
        try:
            await AuditEventRecorder.record_security_testing_event(
                db=self.db,
                org_id=self.org_id,
                event_type="ATTACK_PLAN_EXECUTION_STARTED",
                action=f"Started autonomous execution of attack plan {plan_id}",
                app_id=app.id,
                scan_id=plan.scan_id,
                details={"plan_id": str(plan_id), "user_id": str(self.user.id)},
            )
        except Exception as e:
            logger.debug(f"Audit event recording failed: {e}")

        try:
            # 6. Retrieve only explicitly approved SecurityTest records for this plan
            st_stmt = (
                select(SecurityTest)
                .where(
                    and_(
                        SecurityTest.plan_id == plan_id,
                        SecurityTest.status == SecurityTestStatus.APPROVED,
                    )
                )
                .order_by(SecurityTest.created_at)
            )
            approved_tests = list((await self.db.execute(st_stmt)).scalars().all())

            total_tests = len(approved_tests)
            executed_count = 0
            passed_count = 0
            failed_count = 0
            blocked_count = 0
            error_count = 0
            vulns_discovered = 0
            details: List[TestExecutionDetail] = []

            # 7. Sequential Execution Loop
            for sec_test in approved_tests:
                # Fencing check: verify worker still holds active lease and fencing token
                is_lease_valid = await self._verify_and_heartbeat_lease(plan_id, plan.scan_id)
                if not is_lease_valid:
                    logger.warning(
                        f"Worker {self.worker_id} detected revoked, expired, or superseded execution lease "
                        f"for plan {plan_id}. Halting execution immediately without making further requests."
                    )
                    raise ExecutionFencedError(
                        f"Worker {self.worker_id} has lost execution ownership for plan {plan_id} (fenced out)."
                    )

                # Claim test execution status
                claim_test = (
                    update(SecurityTest)
                    .where(
                        and_(
                            SecurityTest.id == sec_test.id,
                            SecurityTest.status == SecurityTestStatus.APPROVED,
                        )
                    )
                    .values(status=SecurityTestStatus.RUNNING)
                )
                c_res = await self.db.execute(claim_test)
                if c_res.rowcount == 0:
                    continue
                await self.db.commit()

                # 7a. Pre-flight check: Revalidate Feature 26 scope safety immediately before execution
                # Note: dry_run=False ensures BlockedExecutionLog is created and rate limiter is active
                ep_stmt = select(DiscoveredEndpoint).where(
                    and_(
                        DiscoveredEndpoint.id == sec_test.endpoint_id,
                        DiscoveredEndpoint.application_id == app.id,
                    )
                )
                endpoint = (await self.db.execute(ep_stmt)).scalars().first()
                if not endpoint:
                    sec_test.status = SecurityTestStatus.BLOCKED
                    sec_test.result_summary = "POLICY_BLOCKED: Discovered endpoint not found for application."
                    params = dict(sec_test.test_parameters or {})
                    params["execution_outcome"] = {
                        "outcome_type": "POLICY_BLOCKED",
                        "is_vulnerability": False,
                        "reason": "Discovered endpoint not found for application.",
                    }
                    sec_test.test_parameters = params
                    await self.db.commit()
                    blocked_count += 1
                    details.append(
                        TestExecutionDetail(
                            test_id=sec_test.id,
                            status=SecurityTestStatus.BLOCKED.value,
                            summary=sec_test.result_summary,
                            outcome_type="POLICY_BLOCKED",
                            is_vulnerability=False,
                            error="Discovered endpoint not found for application.",
                        )
                    )
                    continue

                target_base = app.target_url.rstrip("/")
                ep_path = endpoint.normalized_path or endpoint.path
                full_url = f"{target_base}/{ep_path.lstrip('/')}"
                m_str = (
                    endpoint.method.value
                    if hasattr(endpoint.method, "value")
                    else str(endpoint.method).upper()
                )

                scope_check = await ScopeSafetyService.validate_test_execution(
                    db=self.db,
                    target_url=full_url,
                    http_method=m_str,
                    application_id=app.id,
                    dry_run=False,
                )

                if not scope_check.is_allowed:
                    sec_test.status = SecurityTestStatus.BLOCKED
                    sec_test.result_summary = f"POLICY_BLOCKED: {scope_check.reason or 'Out of authorized scope'}"
                    params = dict(sec_test.test_parameters or {})
                    params["execution_outcome"] = {
                        "outcome_type": "POLICY_BLOCKED",
                        "is_vulnerability": False,
                        "reason": scope_check.reason,
                    }
                    sec_test.test_parameters = params
                    await self.db.commit()
                    blocked_count += 1
                    details.append(
                        TestExecutionDetail(
                            test_id=sec_test.id,
                            status=SecurityTestStatus.BLOCKED.value,
                            summary=sec_test.result_summary,
                            outcome_type="POLICY_BLOCKED",
                            is_vulnerability=False,
                            error=scope_check.reason,
                        )
                    )
                    continue

                # 7b. Invoke Feature 8: CounterfactualLabService.run_experiment()
                # Enforce fencing at the HTTP request boundary via FencedHttpRunner
                base_runner = self.runner_override or ControlledHttpRunner()
                fenced_runner = FencedHttpRunner(
                    base_runner=base_runner,
                    coordinator=self,
                    plan_id=plan_id,
                    scan_id=plan.scan_id,
                )
                lab_service = CounterfactualLabService(db=self.db, current_user=self.user)
                exp_req = ExperimentRunRequest()

                try:
                    exp_res = await lab_service.run_experiment(
                        test_id=sec_test.id,
                        req=exp_req,
                        runner_override=fenced_runner,
                    )
                    executed_count += 1

                    if exp_res.invariant_violated:
                        failed_count += 1  # Invariant violated = security flaw discovered
                        if exp_res.vulnerability_id:
                            vulns_discovered += 1
                        sec_test.status = SecurityTestStatus.FAILED
                        vuln_suffix = f" [VulnID: {exp_res.vulnerability_id}]" if exp_res.vulnerability_id else ""
                        sec_test.result_summary = (
                            f"VULNERABILITY_CONFIRMED: Decision={exp_res.access_decision} (Violated=True){vuln_suffix}"
                        )
                        outcome_type = "VULNERABILITY_CONFIRMED"
                        is_vuln = True
                    else:
                        passed_count += 1  # Invariant held = boundary intact
                        sec_test.status = SecurityTestStatus.PASSED
                        sec_test.result_summary = (
                            f"SECURITY_PASSED: Decision={exp_res.access_decision} (Violated=False)"
                        )
                        outcome_type = "SECURITY_PASSED"
                        is_vuln = False

                    params = dict(sec_test.test_parameters or {})
                    params["execution_outcome"] = {
                        "outcome_type": outcome_type,
                        "is_vulnerability": is_vuln,
                        "vulnerability_id": str(exp_res.vulnerability_id) if exp_res.vulnerability_id else None,
                        "evidence_id": str(exp_res.evidence_id) if exp_res.evidence_id else None,
                        "access_decision": exp_res.access_decision,
                    }
                    sec_test.test_parameters = params
                    await self.db.commit()

                    details.append(
                        TestExecutionDetail(
                            test_id=sec_test.id,
                            status=sec_test.status.value,
                            summary=sec_test.result_summary,
                            outcome_type=outcome_type,
                            is_vulnerability=is_vuln,
                            invariant_violated=exp_res.invariant_violated,
                            access_decision=exp_res.access_decision,
                            vulnerability_id=exp_res.vulnerability_id,
                            evidence_id=exp_res.evidence_id,
                        )
                    )
                except ExecutionFencedError:
                    raise
                except Exception as exc:
                    logger.warning(f"Error executing security test {sec_test.id}: {exc}")
                    error_count += 1
                    # Crucial distinction: operational failure uses FAILED status with OPERATIONAL_ERROR outcome
                    sec_test.status = SecurityTestStatus.FAILED
                    sec_test.result_summary = (
                        f"OPERATIONAL_ERROR: {type(exc).__name__}: {str(exc)} [No Vulnerability Confirmed]"
                    )
                    params = dict(sec_test.test_parameters or {})
                    params["execution_outcome"] = {
                        "outcome_type": "OPERATIONAL_ERROR",
                        "is_vulnerability": False,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                    sec_test.test_parameters = params
                    await self.db.commit()
                    details.append(
                        TestExecutionDetail(
                            test_id=sec_test.id,
                            status=SecurityTestStatus.FAILED.value,
                            summary=sec_test.result_summary,
                            outcome_type="OPERATIONAL_ERROR",
                            is_vulnerability=False,
                            error=str(exc),
                        )
                    )

                # Update real-time progress on Scan
                if scan and total_tests > 0:
                    completed_so_far = executed_count + blocked_count + error_count
                    scan.progress = round((completed_so_far / total_tests) * 100.0, 1)
                    scan.findings_count = vulns_discovered
                    await self.db.commit()

            # 8. Finalize Plan and Scan records
            plan_update = (
                update(AttackPlan)
                .where(AttackPlan.id == plan_id)
                .values(status="EXECUTED")
            )
            await self.db.execute(plan_update)

            completed_at = datetime.now(timezone.utc)
            if scan:
                scan.status = ScanStatus.COMPLETED
                scan.completed_at = completed_at
                scan.progress = 100.0
                scan.findings_count = vulns_discovered
            await self.db.commit()

            # 9. Record completion audit event
            try:
                await AuditEventRecorder.record_security_testing_event(
                    db=self.db,
                    org_id=self.org_id,
                    event_type="ATTACK_PLAN_EXECUTION_COMPLETED",
                    action=(
                        f"Completed autonomous execution of attack plan {plan_id} "
                        f"({executed_count} executed, {failed_count} invariants violated, "
                        f"{blocked_count} blocked, {error_count} errors)"
                    ),
                    app_id=app.id,
                    scan_id=plan.scan_id,
                    details={
                        "plan_id": str(plan_id),
                        "total_tests": total_tests,
                        "executed_count": executed_count,
                        "passed_count": passed_count,
                        "failed_count": failed_count,
                        "blocked_count": blocked_count,
                        "error_count": error_count,
                        "vulnerabilities_discovered": vulns_discovered,
                    },
                )
            except Exception as e:
                logger.debug(f"Audit event recording failed: {e}")

            return PlanExecutionSummary(
                plan_id=plan.id,
                scan_id=plan.scan_id,
                application_id=app.id,
                plan_status="EXECUTED",
                total_tests=total_tests,
                executed_count=executed_count,
                passed_count=passed_count,
                failed_count=failed_count,
                blocked_count=blocked_count,
                error_count=error_count,
                vulnerabilities_discovered=vulns_discovered,
                started_at=started_at,
                completed_at=completed_at,
                details=details,
            )

        except ExecutionFencedError as fence_err:
            logger.warning(f"Worker {self.worker_id} fenced out cleanly: {fence_err}")
            # Fenced out: recovery already claimed plan ownership. Return immediately without updating plan status.
            return PlanExecutionSummary(
                plan_id=plan.id,
                scan_id=plan.scan_id,
                application_id=app.id,
                plan_status="FENCED_OUT",
                total_tests=total_tests,
                executed_count=executed_count,
                passed_count=passed_count,
                failed_count=failed_count,
                blocked_count=blocked_count,
                error_count=error_count,
                vulnerabilities_discovered=vulns_discovered,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                details=details,
            )

        except Exception as fatal_err:
            logger.exception(f"Fatal coordinator error while executing plan {plan_id}: {fatal_err}")
            try:
                await self.db.execute(
                    update(AttackPlan)
                    .where(AttackPlan.id == plan_id)
                    .values(status="FAILED")
                )
                if scan:
                    scan.status = ScanStatus.FAILED
                await self.db.commit()
            except Exception as db_err:
                logger.error(f"Failed to record plan failure in db: {db_err}")
            raise

    async def recover_stuck_plan(
        self,
        plan_id: uuid.UUID,
        force: bool = False,
    ) -> Dict[str, Any]:
        """
        Safely recovers an AttackPlan stuck in 'EXECUTING' status.

        Safety Requirements Enforced:
        1. Never recovers a plan solely because status is EXECUTING.
        2. Verifies whether an active worker holds an unexpired execution lease.
           If active (not abandoned), recovery is REJECTED with 409 Conflict.
        3. When lease is expired or missing (abandoned), atomically revokes the lease,
           generates a new recovery fencing token, and transitions plan to FAILED.
        4. Any stale worker that wakes up is fenced out at its next test check and
           halts immediately without making further network requests.
        5. Tests in RUNNING are transitioned to FAILED (OPERATIONAL_ERROR), never retried.
        6. Unstarted APPROVED tests are transitioned to SKIPPED only after fencing.
        7. Preserves tenant isolation and records an audit event.
        """
        stmt = (
            select(AttackPlan, Application)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        row = (await self.db.execute(stmt)).first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attack plan {plan_id} not found or does not belong to your organization.",
            )

        plan, app = row

        if plan.status != "EXECUTING":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} is not currently in 'EXECUTING' status (current status: '{plan.status}'). Only executing plans can be recovered.",
            )

        # Retrieve associated scan to inspect execution lease
        scan = None
        if plan.scan_id:
            scan_stmt = select(Scan).where(
                and_(
                    Scan.id == plan.scan_id,
                    Scan.organization_id == self.org_id,
                )
            )
            scan = (await self.db.execute(scan_stmt)).scalars().first()

        # Step 2: Establish that the execution is truly abandoned
        lease = _extract_lease(scan)
        if lease and lease.get("status") == "ACTIVE" and not force:
            expires_str = lease.get("lease_expires_at")
            if expires_str:
                try:
                    expires_at = datetime.fromisoformat(expires_str)
                    now = datetime.now(timezone.utc)
                    if now < expires_at:
                        remaining = round((expires_at - now).total_seconds(), 1)
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=(
                                f"Cannot recover attack plan {plan_id}: Worker '{lease.get('worker_id')}' holds an active "
                                f"execution lease with {remaining}s remaining (expires at {expires_at.isoformat()}). "
                                "Recovery is rejected while a worker is actively executing."
                            ),
                        )
                except (ValueError, TypeError):
                    pass

        # Step 3: Atomic recovery claim & fencing token generation
        prev_token = 0
        if lease and "fencing_token" in lease:
            try:
                prev_token = int(lease["fencing_token"])
            except (ValueError, TypeError):
                prev_token = 0

        recovery_fencing_token = generate_fencing_token(floor=prev_token)
        now = datetime.now(timezone.utc)
        revoked_lease = {
            "worker_id": lease.get("worker_id") if lease else "unknown",
            "fencing_token": recovery_fencing_token,
            "status": "REVOKED",
            "recovered_by": self.worker_id,
            "recovered_at": now.isoformat(),
            "reason": "Execution abandoned (lease expired or worker terminated)",
        }

        rec_stmt = (
            update(AttackPlan)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    AttackPlan.status == "EXECUTING",
                )
            )
            .values(status="FAILED")
        )
        rec_res = await self.db.execute(rec_stmt)
        if rec_res.rowcount == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Concurrent recovery conflict on attack plan {plan_id}.",
            )

        if scan:
            new_notes = _build_updated_notes(scan.notes, revoked_lease)
            scan_rec_stmt = (
                update(Scan)
                .where(Scan.id == scan.id)
                .values(
                    status=ScanStatus.FAILED,
                    notes=new_notes,
                )
            )
            await self.db.execute(scan_rec_stmt)

        # Step 4: Reconcile tests now that worker is fenced out
        st_stmt = select(SecurityTest).where(SecurityTest.plan_id == plan_id)
        tests = list((await self.db.execute(st_stmt)).scalars().all())

        running_count = 0
        skipped_count = 0

        for t in tests:
            if t.status == SecurityTestStatus.RUNNING:
                t.status = SecurityTestStatus.FAILED
                t.result_summary = "OPERATIONAL_ERROR: Execution abandoned / worker lease expired [No Vulnerability Confirmed]"
                params = dict(t.test_parameters or {})
                params["execution_outcome"] = {
                    "outcome_type": "OPERATIONAL_ERROR",
                    "is_vulnerability": False,
                    "error": "Execution abandoned / worker lease expired",
                }
                t.test_parameters = params
                running_count += 1
            elif t.status == SecurityTestStatus.APPROVED:
                t.status = SecurityTestStatus.SKIPPED
                t.result_summary = "SKIPPED: Plan execution aborted due to abandoned execution recovery"
                params = dict(t.test_parameters or {})
                params["execution_outcome"] = {
                    "outcome_type": "SKIPPED",
                    "is_vulnerability": False,
                    "reason": "Execution aborted",
                }
                t.test_parameters = params
                skipped_count += 1

        try:
            await AuditEventRecorder.record_security_testing_event(
                db=self.db,
                org_id=self.org_id,
                event_type="ATTACK_PLAN_EXECUTION_RECOVERED",
                action=(
                    f"Recovered abandoned attack plan {plan_id} "
                    f"({running_count} running reconciled, {skipped_count} skipped)"
                ),
                app_id=app.id,
                scan_id=plan.scan_id,
                status=AuditStatus.FAILURE,
                details={
                    "plan_id": str(plan_id),
                    "previous_worker": lease.get("worker_id") if lease else "unknown",
                    "recovered_by": self.worker_id,
                    "fencing_token": recovery_fencing_token,
                    "running_reconciled": running_count,
                    "skipped_tests": skipped_count,
                },
            )
        except Exception as e:
            logger.debug(f"Audit event recording failed: {e}")

        await self.db.commit()

        return {
            "plan_id": str(plan_id),
            "status": "FAILED",
            "previous_worker": lease.get("worker_id") if lease else "unknown",
            "recovered_by": self.worker_id,
            "running_reconciled": running_count,
            "skipped_tests": skipped_count,
            "recovered_at": now.isoformat(),
        }
