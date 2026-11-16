import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole
from app.features.counterfactual_lab.schemas import (
    ExperimentRunRequest,
    CounterfactualExperimentResponse,
)
from app.features.counterfactual_lab.service import CounterfactualLabService

router = APIRouter()

EXPERIMENT_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

EXPERIMENT_RUN_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
)


@router.post(
    "/experiments/{test_id}/run",
    response_model=CounterfactualExperimentResponse,
    status_code=status.HTTP_200_OK,
    summary="Run controlled counterfactual differential experiment for a security test",
)
async def run_experiment(
    test_id: uuid.UUID,
    req: ExperimentRunRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*EXPERIMENT_RUN_ROLES)),
) -> CounterfactualExperimentResponse:
    """
    Executes a controlled 3-stage differential experiment:
    1. Baseline (authorized context / original identity)
    2. Control (unauthenticated / missing identity)
    3. Attack (differential synthetic identity)

    Evaluates invariant assertions (BOLA, tenant boundary, role elevation)
    and hands off confirmed findings to the canonical verification pipeline.
    """
    service = CounterfactualLabService(db=db, current_user=current_user)
    return await service.run_experiment(test_id=test_id, req=req)


@router.get(
    "/experiments/{test_id}",
    response_model=CounterfactualExperimentResponse,
    status_code=status.HTTP_200_OK,
    summary="Get counterfactual experiment results for a security test",
)
async def get_experiment(
    test_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*EXPERIMENT_READ_ROLES)),
) -> CounterfactualExperimentResponse:
    service = CounterfactualLabService(db=db, current_user=current_user)
    return await service.get_experiment(test_id=test_id)


@router.get(
    "/experiments",
    response_model=List[CounterfactualExperimentResponse],
    status_code=status.HTTP_200_OK,
    summary="List counterfactual experiments with optional filtering",
)
async def list_experiments(
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    plan_id: Optional[uuid.UUID] = Query(None, description="Filter by attack plan ID"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*EXPERIMENT_READ_ROLES)),
) -> List[CounterfactualExperimentResponse]:
    service = CounterfactualLabService(db=db, current_user=current_user)
    return await service.list_experiments(
        application_id=application_id,
        plan_id=plan_id,
        limit=limit,
        offset=offset,
    )
