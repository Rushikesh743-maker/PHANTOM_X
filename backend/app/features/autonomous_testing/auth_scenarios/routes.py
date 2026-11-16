import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    AuthScenarioMatrixResponse,
    AuthScenarioSummaryResponse,
    GenerateAuthTestsRequest,
)
from app.features.autonomous_testing.auth_scenarios.service import AuthScenarioService

router = APIRouter()

AUTH_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

AUTH_EXEC_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
)


@router.get(
    "/matrix",
    response_model=AuthScenarioMatrixResponse,
    summary="Get application AuthN/AuthZ scenario matrix",
    description="Compiles systematic authentication and authorization scenario definitions across all discovered endpoints.",
)
async def get_scenario_matrix(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    archetype: Optional[List[AuthScenarioArchetype]] = Query(None, description="Filter by archetype"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*AUTH_READ_ROLES)),
) -> AuthScenarioMatrixResponse:
    service = AuthScenarioService(db=db, current_user=current_user)
    return await service.compile_matrix(
        application_id=application_id,
        environment_id=environment_id,
        archetypes=archetype,
    )


@router.get(
    "/summary",
    response_model=AuthScenarioSummaryResponse,
    summary="Get AuthN/AuthZ scenario summary metrics",
    description="Returns aggregate counts of scenarios by archetype, expected decisions, and environment restrictions.",
)
async def get_scenario_summary(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*AUTH_READ_ROLES)),
) -> AuthScenarioSummaryResponse:
    service = AuthScenarioService(db=db, current_user=current_user)
    return await service.get_summary(
        application_id=application_id,
        environment_id=environment_id,
    )


@router.post(
    "/generate-tests",
    response_model=List[AuthScenarioDefinition],
    status_code=status.HTTP_200_OK,
    summary="Generate candidate AuthN/AuthZ security scenarios",
    description="Compiles candidate scenario definitions ready for consumption by Feature 7 Autonomous Test Planning.",
)
async def generate_auth_tests(
    req: GenerateAuthTestsRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*AUTH_EXEC_ROLES)),
) -> List[AuthScenarioDefinition]:
    service = AuthScenarioService(db=db, current_user=current_user)
    return await service.compile_candidates(
        application_id=req.application_id,
        environment_id=req.environment_id,
        max_candidates=req.max_scenarios,
    )
