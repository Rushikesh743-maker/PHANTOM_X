import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole
from app.features.attack_chains.schemas import (
    SynthesizeChainsRequest,
    AttackChainDetailResponse,
    ChokePointReport,
)
from app.features.attack_chains.service import AttackChainService

router = APIRouter()

CHAIN_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

CHAIN_WRITE_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
)


@router.post(
    "/synthesize",
    response_model=List[AttackChainDetailResponse],
    status_code=status.HTTP_201_CREATED,
    summary="Synthesize multi-stage attack chains from confirmed vulnerabilities and API topology",
)
async def synthesize_attack_chains(
    req: SynthesizeChainsRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*CHAIN_WRITE_ROLES)),
) -> List[AttackChainDetailResponse]:
    """
    Synthesizes multi-stage attack graphs from confirmed vulnerabilities,
    lineage edges, discovered workflows, and endpoint topology.
    Enforces strict 5-label provenance tracking and composite verification.
    Strictly PASSIVE: performs zero outbound network execution.
    """
    service = AttackChainService(db=db, current_user=current_user)
    return await service.synthesize_chains(req=req)


@router.get(
    "",
    response_model=List[AttackChainDetailResponse],
    status_code=status.HTTP_200_OK,
    summary="List attack chains with optional application and scan filters",
)
@router.get(
    "/",
    response_model=List[AttackChainDetailResponse],
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
async def list_attack_chains(
    app_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID (legacy parameter)"),
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    scan_id: Optional[uuid.UUID] = Query(None, description="Filter by scan ID"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*CHAIN_READ_ROLES)),
) -> List[AttackChainDetailResponse]:
    effective_app_id = application_id or app_id
    service = AttackChainService(db=db, current_user=current_user)
    return await service.list_chains(
        application_id=effective_app_id,
        scan_id=scan_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{chain_id}",
    response_model=AttackChainDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve detailed attack graph with node/edge provenance and choke points",
)
async def get_attack_chain(
    chain_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*CHAIN_READ_ROLES)),
) -> AttackChainDetailResponse:
    service = AttackChainService(db=db, current_user=current_user)
    return await service.get_chain(chain_id=chain_id)


@router.get(
    "/{chain_id}/choke-points",
    response_model=ChokePointReport,
    status_code=status.HTTP_200_OK,
    summary="Retrieve deterministic choke-point and articulation vertex analysis for an attack chain",
)
async def get_chain_choke_points(
    chain_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*CHAIN_READ_ROLES)),
) -> ChokePointReport:
    service = AttackChainService(db=db, current_user=current_user)
    return await service.get_choke_points(chain_id=chain_id)
