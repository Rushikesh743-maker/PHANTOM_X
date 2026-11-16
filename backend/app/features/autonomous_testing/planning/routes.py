import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole
from app.features.autonomous_testing.planning.schemas import (
    PlanGenerateRequest,
    AttackPlanSummaryResponse,
    AttackPlanDetailResponse,
    PlanActionRequest,
)
from app.features.autonomous_testing.planning.service import AutonomousPlanningService

router = APIRouter()

PLANNING_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

PLANNING_EXEC_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
)

PLANNING_APPROVE_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
)


@router.post(
    "/generate",
    response_model=AttackPlanDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an autonomous security attack plan",
    description="Analyzes structural and behavioral application context and compiles prioritized, explainable test scenarios in DRAFT status.",
)
async def generate_plan(
    req: PlanGenerateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_EXEC_ROLES)),
) -> AttackPlanDetailResponse:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.generate_plan(req)


@router.get(
    "/plans",
    response_model=List[AttackPlanSummaryResponse],
    summary="List attack plans",
    description="Lists generated attack plans with status, scenario counts, and highest priority scores.",
)
async def list_plans(
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    scan_id: Optional[uuid.UUID] = Query(None, description="Filter by scan ID"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_READ_ROLES)),
) -> List[AttackPlanSummaryResponse]:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.list_plans(
        application_id=application_id,
        scan_id=scan_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/plans/{plan_id}",
    response_model=AttackPlanDetailResponse,
    summary="Get attack plan details",
    description="Retrieves a complete attack plan with detailed scenarios, hypotheses, and scope validation results.",
)
async def get_plan(
    plan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_READ_ROLES)),
) -> AttackPlanDetailResponse:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.get_plan(plan_id)


@router.post(
    "/plans/{plan_id}/approve",
    response_model=AttackPlanDetailResponse,
    summary="Approve an attack plan",
    description="Formally approves a DRAFT attack plan for execution under Central Safety Policy and dispatches it for asynchronous Celery execution.",
)
async def approve_plan(
    plan_id: uuid.UUID,
    action: Optional[PlanActionRequest] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_APPROVE_ROLES)),
) -> AttackPlanDetailResponse:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    notes = action.notes if action else None
    return await service.approve_plan(plan_id, notes=notes)


@router.post(
    "/plans/{plan_id}/reject",
    response_model=AttackPlanDetailResponse,
    summary="Reject an attack plan",
    description="Rejects an attack plan and marks its planned tests as BLOCKED.",
)
async def reject_plan(
    plan_id: uuid.UUID,
    action: Optional[PlanActionRequest] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_APPROVE_ROLES)),
) -> AttackPlanDetailResponse:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    notes = action.notes if action else None
    return await service.reject_plan(plan_id, notes=notes)


@router.post(
    "/plans/{plan_id}/redispatch",
    response_model=AttackPlanDetailResponse,
    summary="Redispatch an approved attack plan to Celery",
    description="Explicitly re-enqueues an approved plan whose prior Celery dispatch was interrupted or blocked by broker unavailability. Refuses if worker lease is currently active.",
)
async def redispatch_plan(
    plan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*PLANNING_APPROVE_ROLES)),
) -> AttackPlanDetailResponse:
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.redispatch_plan(plan_id)

