import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.database.session import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.application import Application
from app.models.security_test import AttackPlan
from app.features.autonomous_testing.planning.service import AutonomousPlanningService
from app.features.autonomous_testing.planning.schemas import (
    PlanGenerateRequest,
    AttackPlanDetailResponse,
    PlanActionRequest,
)

router = APIRouter()


@router.get("/", response_model=List[AttackPlanDetailResponse])
async def list_attack_plans(
    app_id: Optional[uuid.UUID] = None,
    scan_id: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List generated autonomous attack plans with tenant isolation."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    summaries = await service.list_plans(application_id=app_id, scan_id=scan_id)
    # Return full details for consistency
    plans = []
    for s in summaries:
        plan_detail = await service.get_plan(s.id)
        plans.append(plan_detail)
    return plans


@router.get("/{plan_id}", response_model=AttackPlanDetailResponse)
async def get_attack_plan(
    plan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get attack plan detail."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.get_plan(plan_id)


@router.post("/", response_model=AttackPlanDetailResponse, status_code=status.HTTP_201_CREATED)
async def generate_attack_plan(
    plan_req: PlanGenerateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Generate an autonomous attack plan via AutonomousPlanningService."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.generate_plan(plan_req)


@router.post("/{plan_id}/approve", response_model=AttackPlanDetailResponse)
async def approve_attack_plan(
    plan_id: uuid.UUID,
    action: Optional[PlanActionRequest] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Approve an attack plan for execution under Central Safety Policy and dispatch to Celery."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    notes = action.notes if action else None
    return await service.approve_plan(plan_id, notes=notes)


@router.post("/{plan_id}/reject", response_model=AttackPlanDetailResponse)
async def reject_attack_plan(
    plan_id: uuid.UUID,
    action: Optional[PlanActionRequest] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Reject an attack plan and block its planned tests."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    notes = action.notes if action else None
    return await service.reject_plan(plan_id, notes=notes)


@router.post("/{plan_id}/redispatch", response_model=AttackPlanDetailResponse)
async def redispatch_attack_plan(
    plan_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Redispatch an approved attack plan to Celery worker queue."""
    service = AutonomousPlanningService(db=db, current_user=current_user)
    return await service.redispatch_plan(plan_id)
