import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole

from app.features.business_logic.schemas import (
    BusinessLogicCategory,
    BusinessLogicScenario,
    BusinessLogicScenarioSummaryResponse,
    EvidenceProvenanceType,
    GenerateBusinessLogicScenariosRequest,
    ReviewStatus,
    UpdateScenarioReviewRequest,
)
from app.features.business_logic.service import BusinessLogicScenarioService

router = APIRouter()

SCENARIO_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

SCENARIO_WRITE_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
)


@router.post(
    "/generate",
    response_model=List[BusinessLogicScenario],
    status_code=status.HTTP_201_CREATED,
    summary="Generate evidence-supported business logic attack scenarios",
)
async def generate_business_logic_scenarios(
    req: GenerateBusinessLogicScenariosRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*SCENARIO_WRITE_ROLES)),
) -> List[BusinessLogicScenario]:
    """
    Synthesizes positive and negative business logic scenarios across 10 categories
    based on observed workflows, lineage graphs, and parameter schemas.
    Strictly passive; generates zero live network traffic.
    """
    service = BusinessLogicScenarioService(db=db, current_user=current_user)
    return await service.generate_scenarios(req=req)


@router.get(
    "/scenarios",
    response_model=List[BusinessLogicScenario],
    status_code=status.HTTP_200_OK,
    summary="List generated business logic scenarios with multi-dimensional filters",
)
async def list_business_logic_scenarios(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    workflow_id: Optional[uuid.UUID] = Query(None, description="Filter by workflow ID"),
    category: Optional[BusinessLogicCategory] = Query(None, description="Filter by category"),
    provenance: Optional[EvidenceProvenanceType] = Query(None, description="Filter by provenance level"),
    review_status: Optional[ReviewStatus] = Query(None, description="Filter by human review status"),
    min_confidence: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum confidence threshold"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*SCENARIO_READ_ROLES)),
) -> List[BusinessLogicScenario]:
    service = BusinessLogicScenarioService(db=db, current_user=current_user)
    return await service.list_scenarios(
        application_id=application_id,
        workflow_id=workflow_id,
        category=category,
        provenance=provenance,
        review_status=review_status,
        min_confidence=min_confidence,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/scenarios/{scenario_id}",
    response_model=BusinessLogicScenario,
    status_code=status.HTTP_200_OK,
    summary="Retrieve detailed business logic scenario definition and rule context",
)
async def get_business_logic_scenario(
    scenario_id: str,
    application_id: Optional[uuid.UUID] = Query(None, description="Optional application filter"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*SCENARIO_READ_ROLES)),
) -> BusinessLogicScenario:
    service = BusinessLogicScenarioService(db=db, current_user=current_user)
    return await service.get_scenario(scenario_id=scenario_id, application_id=application_id)


@router.patch(
    "/scenarios/{scenario_id}/review",
    response_model=BusinessLogicScenario,
    status_code=status.HTTP_200_OK,
    summary="Update human review status for a business logic scenario candidate",
)
async def update_scenario_review(
    scenario_id: str,
    req: UpdateScenarioReviewRequest,
    application_id: Optional[uuid.UUID] = Query(None, description="Optional application filter"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*SCENARIO_WRITE_ROLES)),
) -> BusinessLogicScenario:
    """
    Updates the review status (ACCEPTED, REJECTED, PENDING_REVIEW) of a scenario.
    AUDITOR role is strictly prohibited from mutating review state.
    """
    service = BusinessLogicScenarioService(db=db, current_user=current_user)
    return await service.update_review(
        scenario_id=scenario_id, req=req, application_id=application_id
    )


@router.get(
    "/summary",
    response_model=BusinessLogicScenarioSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve aggregate statistics and breakdown for business logic scenarios",
)
async def get_business_logic_summary(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*SCENARIO_READ_ROLES)),
) -> BusinessLogicScenarioSummaryResponse:
    service = BusinessLogicScenarioService(db=db, current_user=current_user)
    return await service.get_summary(application_id=application_id)
