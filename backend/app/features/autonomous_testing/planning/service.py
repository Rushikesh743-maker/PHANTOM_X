import uuid
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, desc, delete

from app.models.user import User
from app.models.application import Application, ApplicationEnvironment
from app.models.scan import Scan, ScanConfiguration
from app.models.security_test import AttackPlan, SecurityTest
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import ExecutionMode, ScanStatus, SecurityTestStatus, SafetyClassification
from app.services.scope_safety_service import ScopeSafetyService
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

from app.features.autonomous_testing.planning.schemas import (
    PlanGenerateRequest,
    PlannedScenario,
    AttackPlanSummaryResponse,
    AttackPlanDetailResponse,
    PlanActionRequest,
)
from app.features.autonomous_testing.planning.context_aggregator import (
    ContextAggregator,
    PlanningContext,
)
from app.features.autonomous_testing.planning.hypothesis_generator import (
    HypothesisGenerator,
)

logger = logging.getLogger("phantom_x.planning.service")


class AutonomousPlanningService:
    """
    Autonomous Test Planning Service.
    Compiles factual context, generates evidence-based test hypotheses, prioritizes them,
    validates safety boundaries, and persists draft attack plans without executing tests.
    """

    def __init__(self, db: AsyncSession, current_user: User):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id

    async def _verify_application(self, app_id: uuid.UUID) -> Application:
        stmt = select(Application).where(
            and_(
                Application.id == app_id,
                Application.organization_id == self.org_id,
            )
        )
        app = (await self.db.execute(stmt)).scalars().first()
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application {app_id} not found or does not belong to your organization.",
            )
        return app

    async def _resolve_scan(self, app: Application, scan_id: Optional[uuid.UUID] = None) -> Scan:
        """Finds or provisions an associated scan for the attack plan foreign key."""
        if scan_id:
            scan_stmt = select(Scan).where(
                and_(
                    Scan.id == scan_id,
                    Scan.application_id == app.id,
                    Scan.organization_id == self.org_id,
                )
            )
            scan = (await self.db.execute(scan_stmt)).scalars().first()
            if not scan:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Scan {scan_id} not found for this application.",
                )
            return scan

        # Find latest scan or create a planning baseline scan
        latest_stmt = (
            select(Scan)
            .where(
                and_(
                    Scan.application_id == app.id,
                    Scan.organization_id == self.org_id,
                )
            )
            .order_by(desc(Scan.created_at))
            .limit(1)
        )
        existing = (await self.db.execute(latest_stmt)).scalars().first()
        if existing:
            return existing

        new_scan = Scan(
            id=uuid.uuid4(),
            organization_id=self.org_id,
            application_id=app.id,
            status=ScanStatus.QUEUED,
            progress=0.0,
            findings_count=0,
            notes="Autonomous Planning Initial Scan",
        )
        self.db.add(new_scan)
        await self.db.flush()
        return new_scan

    async def generate_plan(self, req: PlanGenerateRequest) -> AttackPlanDetailResponse:
        app = await self._verify_application(req.application_id)
        scan = await self._resolve_scan(app, req.scan_id)

        # 1. Collect Context across Features 1-6
        context: PlanningContext = await ContextAggregator.collect_context(
            db=self.db,
            application_id=req.application_id,
            organization_id=self.org_id,
            environment_id=req.environment_id,
        )

        if not context.endpoints:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"No discovered endpoints found for application {app.name}. Ingest specifications or run discovery first.",
            )

        # 2. Optionally load Feature 10 Auth Candidates if requested and available
        auth_candidates = []
        if req.include_auth_scenarios:
            try:
                from app.features.autonomous_testing.auth_scenarios.service import (
                    AuthScenarioService,
                )
                auth_svc = AuthScenarioService(db=self.db, current_user=self.user)
                auth_candidates = await auth_svc.compile_candidates(
                    application_id=req.application_id,
                    environment_id=req.environment_id,
                )
            except Exception as e:
                logger.debug(f"Auth scenario candidate generation skipped or failed: {e}")

        # 3. Generate Evidence-Based Hypotheses
        scenarios: List[PlannedScenario] = HypothesisGenerator.generate_hypotheses(
            context=context,
            focus_categories=req.focus_categories,
            max_scenarios=req.max_scenarios,
            auth_candidates=auth_candidates,
        )

        # Filter by min_priority_score if provided
        if req.min_priority_score > 0.0:
            scenarios = [s for s in scenarios if s.priority_score >= req.min_priority_score]

        # 4. Validate Scenarios against Scope Safety Policy
        base_target_url = app.target_url
        if context.environment and context.environment.base_url:
            base_target_url = context.environment.base_url

        for scn in scenarios:
            full_url = f"{base_target_url.rstrip('/')}/{scn.endpoint_path.lstrip('/')}"
            try:
                val_res = await ScopeSafetyService.validate_test_execution(
                    db=self.db,
                    target_url=full_url,
                    http_method=scn.http_method,
                    application_id=req.application_id,
                    dry_run=True,
                )
                scn.scope_validation = {
                    "is_allowed": val_res.is_allowed,
                    "violation_category": val_res.violation_category,
                    "blocked_reason": val_res.blocked_reason,
                }
            except Exception as e:
                scn.scope_validation = {
                    "is_allowed": True,
                    "violation_category": None,
                    "blocked_reason": None,
                    "note": f"Scope pre-flight skipped: {e}",
                }

        # 5. Persist AttackPlan in DRAFT status
        scenarios_json = [s.model_dump(mode="json") for s in scenarios]

        # Check if an authoritative AttackPlan already exists for this scan to prevent duplicates
        existing_plan_stmt = select(AttackPlan).where(AttackPlan.scan_id == scan.id)
        existing_plan = (await self.db.execute(existing_plan_stmt)).scalars().first()

        if existing_plan:
            if existing_plan.status in ("APPROVED", "EXECUTING", "COMPLETED", "EXECUTED"):
                logger.info(f"Scan {scan.id} already has an authoritative plan {existing_plan.id} ({existing_plan.status}).")
                return self._build_detail_response(existing_plan)
            new_plan = existing_plan
            new_plan.scenarios = scenarios_json
            # Remove previous pending tests before re-adding
            await self.db.execute(
                delete(SecurityTest).where(SecurityTest.plan_id == new_plan.id)
            )
        else:
            new_plan = AttackPlan(
                id=uuid.uuid4(),
                scan_id=scan.id,
                application_id=app.id,
                status="DRAFT",
                scenarios=scenarios_json,
            )
            self.db.add(new_plan)
        await self.db.flush()

        # 6. Persist individual SecurityTest records linked to the plan
        for s in scenarios:
            sec_test = SecurityTest(
                id=uuid.uuid4(),
                plan_id=new_plan.id,
                endpoint_id=s.endpoint_id,
                test_category=s.test_category,
                test_parameters=s.model_dump(mode="json"),
                safety_classification=s.safety_classification,
                status=SecurityTestStatus.PENDING,
                result_summary=f"Planned: {s.title}",
            )
            self.db.add(sec_test)

        await self.db.commit()
        await self.db.refresh(new_plan)

        # 7. Record Audit Log
        try:
            await AuditEventRecorder.record_application_event(
                db=self.db,
                org_id=self.org_id,
                app_id=app.id,
                event_type="ATTACK_PLAN_GENERATED",
                action=f"Generated autonomous test plan ({len(scenarios)} scenarios)",
                user_id=self.user.id,
                actor_email=self.user.email,
                details={
                    "plan_id": str(new_plan.id),
                    "scan_id": str(scan.id),
                    "total_scenarios": len(scenarios),
                    "highest_priority": scenarios[0].priority_score if scenarios else 0.0,
                },
            )
        except Exception as e:
            logger.debug(f"Audit log failed: {e}")

        return self._build_detail_response(new_plan)

    async def list_plans(
        self,
        application_id: Optional[uuid.UUID] = None,
        scan_id: Optional[uuid.UUID] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[AttackPlanSummaryResponse]:
        query = (
            select(AttackPlan)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(Application.organization_id == self.org_id)
        )
        if application_id:
            query = query.where(AttackPlan.application_id == application_id)
        if scan_id:
            query = query.where(AttackPlan.scan_id == scan_id)

        query = query.order_by(desc(AttackPlan.created_at)).limit(limit).offset(offset)
        plans = (await self.db.execute(query)).scalars().all()

        return [self._build_summary_response(p) for p in plans]

    async def get_plan(self, plan_id: uuid.UUID) -> AttackPlanDetailResponse:
        query = (
            select(AttackPlan)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        plan = (await self.db.execute(query)).scalars().first()
        if not plan:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attack plan {plan_id} not found.",
            )
        return self._build_detail_response(plan)

    async def approve_plan(self, plan_id: uuid.UUID, notes: Optional[str] = None) -> AttackPlanDetailResponse:
        plan_obj = await self._get_plan_model(plan_id)
        # Idempotency: an already approved or executing plan must not create another execution
        if plan_obj.status in ("APPROVED", "EXECUTING", "COMPLETED", "EXECUTED"):
            return self._build_detail_response(plan_obj, notes=notes)

        if plan_obj.status == "REJECTED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has been REJECTED. Rejected plans cannot be approved.",
            )

        if plan_obj.scan_id:
            scan = await self.db.get(Scan, plan_obj.scan_id)
            if scan and scan.status in (ScanStatus.CANCELLED, ScanStatus.FAILED):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Associated scan {scan.id} is {scan.status.value}. Cannot approve plan for an inactive or failed scan.",
                )

        plan_obj.status = "APPROVED"
        plan_obj.approved_by = self.user.id
        plan_obj.approved_at = datetime.now(timezone.utc)

        # Update linked SecurityTest statuses to APPROVED
        st_stmt = select(SecurityTest).where(
            and_(
                SecurityTest.plan_id == plan_id,
                SecurityTest.status == SecurityTestStatus.PENDING,
            )
        )
        tests = (await self.db.execute(st_stmt)).scalars().all()
        for t in tests:
            t.status = SecurityTestStatus.APPROVED

        # Update linked Scan to QUEUED if present and not already active
        if plan_obj.scan_id:
            scan = await self.db.get(Scan, plan_obj.scan_id)
            if scan and scan.status in (ScanStatus.QUEUED, ScanStatus.PAUSED):
                scan.status = ScanStatus.QUEUED

        await self.db.commit()
        await self.db.refresh(plan_obj)

        try:
            await AuditEventRecorder.record_application_event(
                db=self.db,
                org_id=self.org_id,
                app_id=plan_obj.application_id,
                event_type="ATTACK_PLAN_APPROVED",
                action=f"Approved attack plan {plan_id} for execution",
                user_id=self.user.id,
                actor_email=self.user.email,
                details={"plan_id": str(plan_id), "notes": notes},
            )
        except Exception:
            pass

        # Durable Celery Dispatch to Milestone 1 Coordinator
        task_id = None
        dispatch_error = None
        try:
            from app.tasks.scan_tasks import execute_security_scan_task
            task = execute_security_scan_task.delay(
                plan_id=str(plan_obj.id),
                organization_id=str(self.org_id),
            )
            task_id = getattr(task, "id", None)
            logger.info(f"Dispatched Celery execution task {task_id} for plan {plan_id}")
        except Exception as exc:
            dispatch_error = str(exc)
            logger.error(f"Failed to enqueue Celery task for plan {plan_id}: {exc}")
            try:
                await AuditEventRecorder.record_application_event(
                    db=self.db,
                    org_id=self.org_id,
                    app_id=plan_obj.application_id,
                    event_type="ATTACK_PLAN_DISPATCH_FAILED",
                    action=f"Failed to dispatch Celery execution task for plan {plan_id}",
                    user_id=self.user.id,
                    actor_email=self.user.email,
                    details={"plan_id": str(plan_id), "error": dispatch_error},
                )
            except Exception:
                pass

        resp_notes = notes
        if task_id:
            resp_notes = f"Dispatched task: {task_id}" + (f"; {notes}" if notes else "")
        elif dispatch_error:
            resp_notes = f"Approved; Celery dispatch failed: {dispatch_error}" + (f"; {notes}" if notes else "")

        if plan_obj.scan_id:
            try:
                scan = await self.db.get(Scan, plan_obj.scan_id)
                if scan:
                    scan_notes = {}
                    try:
                        if scan.notes:
                            scan_notes = json.loads(scan.notes) if isinstance(scan.notes, str) else scan.notes
                    except Exception:
                        scan_notes = {"raw": scan.notes} if scan.notes else {}

                    if task_id:
                        scan_notes["dispatch_status"] = "DISPATCHED"
                        scan_notes["celery_task_id"] = str(task_id)
                        scan_notes["dispatch_error"] = None
                    elif dispatch_error:
                        scan_notes["dispatch_status"] = "DISPATCH_FAILED_BROKER_OFFLINE"
                        scan_notes["dispatch_error"] = dispatch_error
                    scan.notes = json.dumps(scan_notes)
                    await self.db.commit()
            except Exception:
                pass

        return self._build_detail_response(plan_obj, notes=resp_notes)

    async def redispatch_plan(self, plan_id: uuid.UUID) -> AttackPlanDetailResponse:
        """
        Explicitly re-enqueues an already APPROVED attack plan to the Celery broker.
        Refuses if the plan is DRAFT, REJECTED, COMPLETED, or EXECUTING under an active lease.
        """
        plan_obj = await self._get_plan_model(plan_id)

        if plan_obj.status == "DRAFT":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} is in DRAFT status. Explicit operator approval is required before dispatch.",
            )
        if plan_obj.status == "REJECTED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has been REJECTED. Rejected plans cannot be dispatched.",
            )
        if plan_obj.status in ("COMPLETED", "EXECUTED"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has already completed execution.",
            )

        # Check for active execution lease on associated scan
        scan = None
        if plan_obj.scan_id:
            scan = await self.db.get(Scan, plan_obj.scan_id)
            if scan:
                if scan.status in (ScanStatus.COMPLETED, ScanStatus.CANCELLED):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Associated scan {scan.id} is {scan.status.value}. Redispatch refused.",
                    )
                if scan.notes:
                    try:
                        notes_dict = json.loads(scan.notes) if isinstance(scan.notes, str) else scan.notes
                        lease = notes_dict.get("execution_lease")
                        if lease and lease.get("status") == "ACTIVE":
                            expires_str = lease.get("lease_expires_at")
                            if expires_str:
                                expires_at = datetime.fromisoformat(expires_str)
                                if datetime.now(timezone.utc) < expires_at:
                                    raise HTTPException(
                                        status_code=status.HTTP_409_CONFLICT,
                                        detail=f"Plan is actively executing under worker lease '{lease.get('worker_id')}'. Redispatch refused to prevent duplicate execution.",
                                    )
                    except (ValueError, TypeError):
                        pass

        if plan_obj.status == "EXECUTING":
            # If marked EXECUTING but worker lease expired, reset status back to APPROVED for safe redispatch
            plan_obj.status = "APPROVED"
            await self.db.commit()
            await self.db.refresh(plan_obj)
        elif plan_obj.status != "APPROVED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attack plan {plan_id} has status '{plan_obj.status}'. Only APPROVED plans can be redispatched.",
            )

        if scan and scan.status == ScanStatus.FAILED:
            scan.status = ScanStatus.QUEUED
            await self.db.commit()

        task_id = None
        dispatch_error = None
        try:
            from app.tasks.scan_tasks import execute_security_scan_task
            task = execute_security_scan_task.delay(
                plan_id=str(plan_obj.id),
                organization_id=str(self.org_id),
            )
            task_id = getattr(task, "id", None)
            logger.info(f"Redispatched Celery execution task {task_id} for plan {plan_id}")
            try:
                await AuditEventRecorder.record_application_event(
                    db=self.db,
                    org_id=self.org_id,
                    app_id=plan_obj.application_id,
                    event_type="ATTACK_PLAN_REDISPATCHED",
                    action=f"Redispatched Celery execution task {task_id} for plan {plan_id}",
                    user_id=self.user.id,
                    actor_email=self.user.email,
                    details={"plan_id": str(plan_id), "task_id": str(task_id)},
                )
            except Exception:
                pass
        except Exception as exc:
            dispatch_error = str(exc)
            logger.error(f"Redispatch failed to enqueue Celery task for plan {plan_id}: {exc}")
            try:
                await AuditEventRecorder.record_application_event(
                    db=self.db,
                    org_id=self.org_id,
                    app_id=plan_obj.application_id,
                    event_type="ATTACK_PLAN_REDISPATCH_FAILED",
                    action=f"Failed to redispatch Celery execution task for plan {plan_id}",
                    user_id=self.user.id,
                    actor_email=self.user.email,
                    details={"plan_id": str(plan_id), "error": dispatch_error},
                )
            except Exception:
                pass

        if scan:
            try:
                scan_notes = {}
                try:
                    if scan.notes:
                        scan_notes = json.loads(scan.notes) if isinstance(scan.notes, str) else scan.notes
                except Exception:
                    scan_notes = {"raw": scan.notes} if scan.notes else {}

                if task_id:
                    scan_notes["dispatch_status"] = "DISPATCHED"
                    scan_notes["celery_task_id"] = str(task_id)
                    scan_notes["dispatch_error"] = None
                elif dispatch_error:
                    scan_notes["dispatch_status"] = "DISPATCH_FAILED_BROKER_OFFLINE"
                    scan_notes["dispatch_error"] = dispatch_error
                scan.notes = json.dumps(scan_notes)
                await self.db.commit()
            except Exception:
                pass

        resp_notes = f"Redispatched task: {task_id}" if task_id else f"Redispatch failed: {dispatch_error}"
        return self._build_detail_response(plan_obj, notes=resp_notes)

    async def reject_plan(self, plan_id: uuid.UUID, notes: Optional[str] = None) -> AttackPlanDetailResponse:
        plan_obj = await self._get_plan_model(plan_id)
        plan_obj.status = "REJECTED"

        # Update linked SecurityTest statuses to BLOCKED
        st_stmt = select(SecurityTest).where(
            and_(
                SecurityTest.plan_id == plan_id,
                SecurityTest.status.in_([SecurityTestStatus.PENDING, SecurityTestStatus.APPROVED]),
            )
        )
        tests = (await self.db.execute(st_stmt)).scalars().all()
        for t in tests:
            t.status = SecurityTestStatus.BLOCKED

        await self.db.commit()
        await self.db.refresh(plan_obj)

        try:
            await AuditEventRecorder.record_application_event(
                db=self.db,
                org_id=self.org_id,
                app_id=plan_obj.application_id,
                event_type="ATTACK_PLAN_REJECTED",
                action=f"Rejected attack plan {plan_id}",
                user_id=self.user.id,
                actor_email=self.user.email,
                details={"plan_id": str(plan_id), "notes": notes},
            )
        except Exception:
            pass

        return self._build_detail_response(plan_obj)

    @classmethod
    async def reconcile_undispatched_approved_plans(
        cls,
        db: AsyncSession,
        grace_period_seconds: int = 15,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        Durable recovery mechanism for approved plans that were committed to the database
        but whose Celery dispatch was interrupted by a process crash before broker enqueue.

        Queries plans where:
        1. AttackPlan.status == "APPROVED"
        2. AttackPlan.approved_at <= now - grace_period
        3. Associated Scan is QUEUED (or has no active worker lease)

        Safely and idempotently dispatches Celery tasks.
        """
        now = datetime.now(timezone.utc)
        threshold = now - timedelta(seconds=grace_period_seconds)

        stmt = (
            select(AttackPlan, Application, Scan)
            .join(Application, AttackPlan.application_id == Application.id)
            .join(Scan, AttackPlan.scan_id == Scan.id)
            .where(
                and_(
                    AttackPlan.status == "APPROVED",
                    AttackPlan.approved_at <= threshold,
                    Scan.status == ScanStatus.QUEUED,
                )
            )
            .order_by(AttackPlan.approved_at.asc())
            .limit(limit)
        )
        results = (await db.execute(stmt)).all()
        recovered = []

        for plan, app, scan in results:
            # Check if an active lease already exists in scan.notes
            lease = None
            if scan.notes:
                try:
                    parsed = json.loads(scan.notes)
                    if isinstance(parsed, dict):
                        lease = parsed.get("execution_lease")
                except Exception:
                    pass

            if lease and lease.get("status") == "ACTIVE":
                continue

            # Idempotently dispatch Celery task
            task_id = None
            error = None
            try:
                from app.tasks.scan_tasks import execute_security_scan_task
                task = execute_security_scan_task.delay(
                    plan_id=str(plan.id),
                    organization_id=str(app.organization_id),
                )
                task_id = getattr(task, "id", None)
                logger.info(
                    f"Recovered undispatched plan {plan.id} via Celery task {task_id}"
                )
                try:
                    await AuditEventRecorder.record_application_event(
                        db=db,
                        org_id=app.organization_id,
                        app_id=app.id,
                        event_type="ATTACK_PLAN_DISPATCH_RECOVERED",
                        action=f"Reconciled and dispatched stranded approved plan {plan.id}",
                        user_id=plan.approved_by,
                        actor_email="system@phantom-x.internal",
                        details={"plan_id": str(plan.id), "task_id": str(task_id)},
                    )
                except Exception:
                    pass
                await db.commit()
            except Exception as exc:
                error = str(exc)
                logger.error(f"Failed to recover dispatch for plan {plan.id}: {exc}")

            recovered.append({
                "plan_id": str(plan.id),
                "organization_id": str(app.organization_id),
                "task_id": str(task_id) if task_id else None,
                "error": error,
            })

        return recovered

    async def _get_plan_model(self, plan_id: uuid.UUID) -> AttackPlan:
        query = (
            select(AttackPlan)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    AttackPlan.id == plan_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        plan = (await self.db.execute(query)).scalars().first()
        if not plan:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attack plan {plan_id} not found.",
            )
        return plan

    def _build_summary_response(self, plan: AttackPlan, notes: Optional[str] = None) -> AttackPlanSummaryResponse:
        scenarios_raw = plan.scenarios if isinstance(plan.scenarios, list) else []
        cat_counts: Dict[str, int] = {}
        safety_counts: Dict[str, int] = {}
        highest_score = 0.0

        for s in scenarios_raw:
            if isinstance(s, dict):
                c = s.get("test_category", "UNKNOWN")
                cat_counts[c] = cat_counts.get(c, 0) + 1
                sf = s.get("safety_classification", "SAFE_READ_ONLY")
                safety_counts[sf] = safety_counts.get(sf, 0) + 1
                score = float(s.get("priority_score", 0.0))
                if score > highest_score:
                    highest_score = score

        return AttackPlanSummaryResponse(
            id=plan.id,
            application_id=plan.application_id,
            scan_id=plan.scan_id,
            status=plan.status,
            total_scenarios=len(scenarios_raw),
            scenarios_by_category=cat_counts,
            scenarios_by_safety=safety_counts,
            highest_priority_score=highest_score,
            created_at=plan.created_at,
            approved_at=plan.approved_at,
            approved_by=plan.approved_by,
            notes=notes,
        )

    def _build_detail_response(self, plan: AttackPlan, notes: Optional[str] = None) -> AttackPlanDetailResponse:
        summary = self._build_summary_response(plan, notes=notes)
        scenarios_raw = plan.scenarios if isinstance(plan.scenarios, list) else []
        parsed_scenarios: List[PlannedScenario] = []

        for s in scenarios_raw:
            if isinstance(s, dict):
                try:
                    parsed_scenarios.append(PlannedScenario.model_validate(s))
                except Exception as e:
                    logger.debug(f"Failed to parse scenario item: {e}")

        return AttackPlanDetailResponse(
            **summary.model_dump(),
            scenarios=parsed_scenarios,
        )
