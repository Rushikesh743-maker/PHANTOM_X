import uuid
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_

from app.database.session import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.scan import Scan, ScanConfiguration
from app.models.application import Application
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from app.models.scope_safety import ApplicationScopePolicy
from app.schemas.scope_safety import ScopeStatus, AuthorizationStatus
from app.features.autonomous_testing.planning.service import AutonomousPlanningService
from app.features.autonomous_testing.planning.schemas import PlanGenerateRequest
from app.features.application_intelligence.api_discovery.service import DiscoveryApiService
from app.websocket.manager import ws_manager
from shared.contracts.models import ScanCreate, ScanResponse, ScanProgress
from shared.enums.common import ScanStatus, ExecutionMode, SecurityTestStatus

logger = logging.getLogger("phantom_x.api.scans")
router = APIRouter()


@router.get("/", response_model=List[ScanResponse])
async def list_scans(
    app_id: Optional[uuid.UUID] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List security scans for the authenticated organization."""
    query = select(Scan).where(Scan.organization_id == current_user.organization_id)
    if app_id:
        query = query.where(Scan.application_id == app_id)
    query = query.offset(skip).limit(limit).order_by(Scan.created_at.desc())
    result = await db.execute(query)
    scans = list(result.scalars().all())

    # Attach plan_id for each scan if exists
    for s in scans:
        p_res = await db.execute(select(AttackPlan.id).where(AttackPlan.scan_id == s.id))
        s.plan_id = p_res.scalar_one_or_none()
    return scans


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def launch_scan(
    scan_in: ScanCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Initiate an authorized security scan session and compile an associated Feature 7 DRAFT attack plan.
    Enforces Feature 26 scope policy authorization and prevents duplicate double-clicks.
    """
    # 1. Verify Application Ownership & Multi-tenant isolation
    result = await db.execute(
        select(Application).where(
            Application.id == scan_in.application_id,
            Application.organization_id == current_user.organization_id,
        )
    )
    app_obj = result.scalars().first()
    if not app_obj:
        raise HTTPException(status_code=404, detail="Target application not found")

    # 2. Verify Feature 26 Scope Authorization
    policy_res = await db.execute(
        select(ApplicationScopePolicy).where(
            ApplicationScopePolicy.application_id == app_obj.id,
            ApplicationScopePolicy.organization_id == current_user.organization_id,
        )
    )
    scope_policy = policy_res.scalars().first()
    if not scope_policy:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Application has no scope policy configured. Feature 26 scope policy is required.",
        )
    if scope_policy.scope_status != ScopeStatus.ACTIVE.value or scope_policy.authorization_status != AuthorizationStatus.AUTHORIZED.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Application scope is not authorized (scope_status={scope_policy.scope_status}, authorization_status={scope_policy.authorization_status}). Scope authorization required before launch.",
        )

    # 3. Double-click & idempotency check (within 10-second window)
    recent_threshold = datetime.now(timezone.utc) - timedelta(seconds=10)
    recent_scan_res = await db.execute(
        select(Scan).where(
            Scan.application_id == app_obj.id,
            Scan.organization_id == current_user.organization_id,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
            Scan.created_at >= recent_threshold,
        ).order_by(Scan.created_at.desc())
    )
    recent_scan = recent_scan_res.scalars().first()
    if recent_scan:
        plan_res = await db.execute(select(AttackPlan.id).where(AttackPlan.scan_id == recent_scan.id))
        existing_plan_id = plan_res.scalar_one_or_none()
        if existing_plan_id:
            recent_scan.plan_id = existing_plan_id
            return recent_scan

    # 4. Create Scan record in QUEUED status
    new_scan = Scan(
        organization_id=app_obj.organization_id,
        application_id=app_obj.id,
        configuration_id=scan_in.configuration_id,
        status=ScanStatus.QUEUED,
        progress=0.0,
        findings_count=0,
        started_at=datetime.now(timezone.utc),
        notes=scan_in.notes
    )
    db.add(new_scan)
    await db.commit()
    await db.refresh(new_scan)

    # 5. Check Discovery Prerequisites & Feature 7 Plan Generation
    plan_id = None
    try:
        ep_count_res = await db.execute(
            select(func.count(DiscoveredEndpoint.id)).where(
                DiscoveredEndpoint.application_id == app_obj.id,
                DiscoveredEndpoint.organization_id == current_user.organization_id,
            )
        )
        ep_count = ep_count_res.scalar() or 0

        if ep_count == 0:
            # Attempt existing controlled discovery crawl
            try:
                clean_seed_paths = [
                    p for p in (scope_policy.permitted_paths or ["/"])
                    if isinstance(p, str) and not any(c in p for c in "*?[]")
                ]
                if not clean_seed_paths:
                    clean_seed_paths = ["/"]
                await DiscoveryApiService.trigger_crawl(
                    db=db,
                    current_user=current_user,
                    application_id=app_obj.id,
                    seed_paths=clean_seed_paths,
                    max_requests=25,
                    timeout_seconds=5.0,
                )
                ep_count_res2 = await db.execute(
                    select(func.count(DiscoveredEndpoint.id)).where(
                        DiscoveredEndpoint.application_id == app_obj.id,
                        DiscoveredEndpoint.organization_id == current_user.organization_id,
                    )
                )
                ep_count = ep_count_res2.scalar() or 0
            except Exception as crawl_err:
                logger.warning(f"Discovery crawl during scan launch failed or timed out: {crawl_err}")

        # 6. Feature 7 Plan Generation (never auto-approves)
        if ep_count == 0:
            # Partial failure state: scan created but plan cannot be generated due to zero endpoints
            new_scan.status = ScanStatus.FAILED
            notes_dict = {}
            try:
                if new_scan.notes:
                    notes_dict = json.loads(new_scan.notes) if isinstance(new_scan.notes, str) else new_scan.notes
            except Exception:
                notes_dict = {"raw": new_scan.notes} if new_scan.notes else {}
            notes_dict["planning_status"] = "FAILED"
            notes_dict["planning_error"] = "Insufficient evidence: zero endpoints discovered. Ingest OpenAPI/HAR specification or verify target application reachability before generating attack plan."
            new_scan.notes = json.dumps(notes_dict)
            await db.commit()
        else:
            try:
                planning_svc = AutonomousPlanningService(db=db, current_user=current_user)
                plan_detail = await planning_svc.generate_plan(
                    PlanGenerateRequest(
                        application_id=app_obj.id,
                        scan_id=new_scan.id,
                        max_scenarios=50,
                    )
                )
                plan_id = plan_detail.id
                notes_dict = {}
                try:
                    if new_scan.notes:
                        notes_dict = json.loads(new_scan.notes) if isinstance(new_scan.notes, str) else new_scan.notes
                except Exception:
                    notes_dict = {"raw": new_scan.notes} if new_scan.notes else {}
                notes_dict["plan_id"] = str(plan_id)
                notes_dict["planning_status"] = "DRAFT_READY"
                new_scan.notes = json.dumps(notes_dict)
                await db.commit()
            except Exception as plan_err:
                logger.error(f"Plan generation failed for scan {new_scan.id}: {plan_err}")
                new_scan.status = ScanStatus.FAILED
                notes_dict = {}
                try:
                    if new_scan.notes:
                        notes_dict = json.loads(new_scan.notes) if isinstance(new_scan.notes, str) else new_scan.notes
                except Exception:
                    notes_dict = {"raw": new_scan.notes} if new_scan.notes else {}
                notes_dict["planning_status"] = "FAILED"
                notes_dict["planning_error"] = str(plan_err)
                new_scan.notes = json.dumps(notes_dict)
                await db.commit()
    except Exception as unexpected_err:
        logger.error(f"Unexpected error during discovery or planning for scan {new_scan.id}: {unexpected_err}", exc_info=True)
        new_scan.status = ScanStatus.FAILED
        notes_dict = {}
        try:
            if new_scan.notes:
                notes_dict = json.loads(new_scan.notes) if isinstance(new_scan.notes, str) else new_scan.notes
        except Exception:
            notes_dict = {"raw": new_scan.notes} if new_scan.notes else {}
        notes_dict["planning_status"] = "FAILED"
        notes_dict["planning_error"] = f"Runtime error: {str(unexpected_err)}"
        new_scan.notes = json.dumps(notes_dict)
        await db.commit()

    # 7. Broadcast event to active WebSockets
    await ws_manager.broadcast_global({
        "type": "SCAN_LAUNCHED",
        "scan_id": str(new_scan.id),
        "application_id": str(app_obj.id),
        "status": new_scan.status.value,
        "plan_id": str(plan_id) if plan_id else None,
    })

    new_scan.plan_id = plan_id
    return new_scan


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan_details(
    scan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get scan execution details and metrics."""
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.organization_id == current_user.organization_id,
        )
    )
    scan = result.scalars().first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    p_res = await db.execute(select(AttackPlan.id).where(AttackPlan.scan_id == scan.id))
    scan.plan_id = p_res.scalar_one_or_none()
    return scan


@router.get("/{scan_id}/progress", response_model=ScanProgress)
async def get_scan_progress(
    scan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get real-time scan progress checkpoint reflecting actual persisted state."""
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.organization_id == current_user.organization_id,
        )
    )
    scan = result.scalars().first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # 1. Lookup associated AttackPlan
    plan_stmt = select(AttackPlan).where(AttackPlan.scan_id == scan_id)
    plan = (await db.execute(plan_stmt)).scalars().first()

    # 2. Count discovered endpoints
    ep_count_stmt = select(func.count(DiscoveredEndpoint.id)).where(
        DiscoveredEndpoint.application_id == scan.application_id,
        DiscoveredEndpoint.organization_id == current_user.organization_id,
    )
    ep_count = (await db.execute(ep_count_stmt)).scalar() or 0

    # 3. Count executed tests
    executed_tests = 0
    if plan:
        tests_count_stmt = select(func.count(SecurityTest.id)).where(
            SecurityTest.plan_id == plan.id,
            SecurityTest.status.in_([
                SecurityTestStatus.PASSED,
                SecurityTestStatus.FAILED,
                SecurityTestStatus.BLOCKED,
                SecurityTestStatus.SKIPPED,
            ])
        )
        executed_tests = (await db.execute(tests_count_stmt)).scalar() or 0

    # 4. Parse notes for lease and dispatch status
    notes_dict = {}
    if scan.notes:
        try:
            notes_dict = json.loads(scan.notes) if isinstance(scan.notes, str) else scan.notes
        except Exception:
            notes_dict = {}

    lease = notes_dict.get("execution_lease", {}) if isinstance(notes_dict, dict) else {}
    is_lease_active = False
    active_worker_id = None
    if isinstance(lease, dict) and lease.get("status") == "ACTIVE":
        expires_str = lease.get("lease_expires_at")
        if expires_str:
            try:
                expires_at = datetime.fromisoformat(expires_str)
                if datetime.now(timezone.utc) < expires_at:
                    is_lease_active = True
                    active_worker_id = lease.get("worker_id")
            except (ValueError, TypeError):
                pass

    dispatch_status = notes_dict.get("dispatch_status") if isinstance(notes_dict, dict) else None

    # 5. Determine dynamic phase from persisted reality
    if scan.status == ScanStatus.CANCELLED:
        current_phase = "CANCELLED"
    elif scan.status == ScanStatus.FAILED:
        if isinstance(notes_dict, dict) and notes_dict.get("planning_status") == "FAILED":
            if "zero endpoints" in (notes_dict.get("planning_error") or "").lower():
                current_phase = "INSUFFICIENT_EVIDENCE_NO_ENDPOINTS"
            else:
                current_phase = "PLAN_GENERATION_FAILED"
        else:
            current_phase = "FAILED"
    elif scan.status == ScanStatus.COMPLETED:
        current_phase = "COMPLETED"
    elif is_lease_active:
        current_phase = "SECURITY_TESTING_EXECUTION"
    elif plan and plan.status == "APPROVED":
        if dispatch_status == "DISPATCH_FAILED_BROKER_OFFLINE":
            current_phase = "DISPATCH_FAILED_BROKER_OFFLINE"
        else:
            current_phase = "DISPATCH_PENDING"
    elif plan and plan.status == "DRAFT":
        current_phase = "AWAITING_OPERATOR_APPROVAL"
    elif plan and plan.status == "REJECTED":
        current_phase = "PLAN_REJECTED"
    elif isinstance(notes_dict, dict) and notes_dict.get("planning_status") == "FAILED":
        current_phase = "INSUFFICIENT_EVIDENCE_NO_ENDPOINTS"
    else:
        current_phase = "INITIALIZING"

    return ScanProgress(
        scan_id=scan.id,
        status=scan.status,
        percent_complete=scan.progress,
        current_phase=current_phase,
        discovered_endpoints_count=ep_count,
        executed_tests_count=executed_tests,
        findings_count=scan.findings_count,
        plan_id=plan.id if plan else None,
        plan_status=plan.status if plan else None,
        active_worker_id=active_worker_id,
        dispatch_status=dispatch_status,
        timestamp=datetime.now(timezone.utc),
    )


@router.post("/{scan_id}/abort", response_model=ScanResponse)
async def abort_scan(
    scan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Safely abort an active security scan."""
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.organization_id == current_user.organization_id,
        )
    )
    scan = result.scalars().first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan.status = ScanStatus.CANCELLED
    scan.completed_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(scan)

    await ws_manager.broadcast_to_scan(str(scan.id), {
        "type": "SCAN_CANCELLED",
        "scan_id": str(scan.id)
    })
    return scan


