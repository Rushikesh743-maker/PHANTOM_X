import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import require_role
from app.models.user import User
from shared.enums.common import UserRole, VulnerabilitySeverity, VulnerabilityStatus

from app.features.risk_scoring.schemas import (
    RiskLevel,
    RemediationPriority,
    VulnerabilityRiskAssessment,
    RiskDistributionSummary,
    AssessRiskRequest,
    PrioritizedVulnerabilitiesQuery,
    PrioritizedVulnerabilitiesResponse,
)
from app.features.risk_scoring.service import RiskScoringService

router = APIRouter()

RISK_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)

RISK_WRITE_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
)


@router.post(
    "/assess",
    response_model=List[VulnerabilityRiskAssessment],
    status_code=status.HTTP_200_OK,
    summary="Trigger deterministic multi-dimensional risk scoring for discovered vulnerabilities",
)
async def assess_vulnerability_risk(
    req: AssessRiskRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*RISK_WRITE_ROLES)),
) -> List[VulnerabilityRiskAssessment]:
    """
    Evaluates discovered vulnerabilities against 6 deterministic dimensions:
    Severity (25%), Exploitability (20%), Business Impact (20%),
    Exposure (15%), Confidence (10%), and Attack-Chain Context (10%).
    Strictly passive; executes zero live exploits.
    AUDITOR role cannot initiate recalculation.
    """
    service = RiskScoringService(db=db, current_user=current_user)
    return await service.assess_and_persist(req=req)


@router.get(
    "/prioritized",
    response_model=PrioritizedVulnerabilitiesResponse,
    status_code=status.HTTP_200_OK,
    summary="List prioritized vulnerabilities with multi-dimensional filtering, sorting, and explanations",
)
async def list_prioritized_vulnerabilities(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    scan_id: Optional[uuid.UUID] = Query(None, description="Optional scan filter"),
    risk_level: Optional[RiskLevel] = Query(None, description="Filter by assigned risk level"),
    severity: Optional[VulnerabilitySeverity] = Query(None, description="Filter by baseline severity"),
    status_filter: Optional[VulnerabilityStatus] = Query(None, alias="status", description="Filter by vulnerability status"),
    min_score: Optional[float] = Query(None, ge=0.0, le=100.0, description="Minimum risk score threshold"),
    max_score: Optional[float] = Query(None, ge=0.0, le=100.0, description="Maximum risk score threshold"),
    choke_point_only: bool = Query(False, description="Filter to choke-point vulnerabilities only"),
    sort_by: str = Query("risk_score", description="Sort field: risk_score, severity, cvss_score, assessed_at"),
    sort_order: str = Query("desc", description="Sort direction: desc, asc"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*RISK_READ_ROLES)),
) -> PrioritizedVulnerabilitiesResponse:
    """
    Returns prioritized vulnerability findings sorted deterministically.
    Accessible to ADMIN, SECURITY_ENGINEER, DEVELOPER, and read-only AUDITOR.
    """
    service = RiskScoringService(db=db, current_user=current_user)
    query = PrioritizedVulnerabilitiesQuery(
        application_id=application_id,
        scan_id=scan_id,
        risk_level=risk_level,
        severity=severity,
        status=status_filter,
        min_score=min_score,
        max_score=max_score,
        choke_point_only=choke_point_only,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )
    items, total = await service.list_prioritized(query)
    return PrioritizedVulnerabilitiesResponse(
        items=items,
        total=total,
        offset=offset,
        limit=limit,
    )


@router.get(
    "/vulnerabilities/{vulnerability_id}",
    response_model=VulnerabilityRiskAssessment,
    status_code=status.HTTP_200_OK,
    summary="Retrieve detailed multi-dimensional risk assessment and factor explanation for a single vulnerability",
)
async def get_vulnerability_risk_assessment(
    vulnerability_id: uuid.UUID,
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*RISK_READ_ROLES)),
) -> VulnerabilityRiskAssessment:
    """
    Returns complete breakdown of 6 scoring dimensions, positive and mitigating factors,
    missing evidence uncertainties, and tailored remediation guidance.
    """
    service = RiskScoringService(db=db, current_user=current_user)
    return await service.get_assessment(application_id=application_id, vulnerability_id=vulnerability_id)


@router.get(
    "/summary",
    response_model=RiskDistributionSummary,
    status_code=status.HTTP_200_OK,
    summary="Retrieve aggregate risk distribution and metrics across findings",
)
async def get_risk_distribution_summary(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    scan_id: Optional[uuid.UUID] = Query(None, description="Optional scan filter"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*RISK_READ_ROLES)),
) -> RiskDistributionSummary:
    """
    Aggregates risk levels, remediation priorities, average risk scores,
    and choke-point counts.
    """
    service = RiskScoringService(db=db, current_user=current_user)
    return await service.get_summary(application_id=application_id, scan_id=scan_id)
