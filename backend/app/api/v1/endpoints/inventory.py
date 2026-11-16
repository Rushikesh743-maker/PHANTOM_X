import uuid
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from shared.enums.common import UserRole
from app.features.application_intelligence.api_inventory_mapping.schemas import (
    TopologyGraphResponse,
    EndpointLineageProfile,
    CoverageGapsReport,
    TestingPriorityReport,
)
from app.features.application_intelligence.api_inventory_mapping.service import (
    ApiInventoryMappingService,
)
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

router = APIRouter()

ALLOWED_GROUPING_STRATEGIES = {"resource", "path", "tag", "none"}
INVENTORY_READ_ROLES = (
    UserRole.ADMIN,
    UserRole.SECURITY_ENGINEER,
    UserRole.DEVELOPER,
    UserRole.AUDITOR,
)


# ==============================================================================
# A. GET /topology
# ==============================================================================

@router.get(
    "/topology",
    response_model=TopologyGraphResponse,
    summary="Get application API topology graph",
    description="Returns lightweight endpoint nodes, resource containment edges, clusters, and lineage dependencies.",
)
async def get_inventory_topology(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    cluster_by: str = Query("resource", description="Clustering method: resource, path, tag, or none"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*INVENTORY_READ_ROLES)),
) -> TopologyGraphResponse:
    strategy = cluster_by.strip().lower()
    if strategy not in ALLOWED_GROUPING_STRATEGIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid cluster_by '{cluster_by}'. Supported values: {sorted(list(ALLOWED_GROUPING_STRATEGIES))}",
        )

    service = ApiInventoryMappingService(db=db, current_user=current_user)
    result = await service.build_topology_graph(
        application_id=application_id,
        environment_id=environment_id,
        cluster_by=strategy,
        db=db,
        current_user=current_user,
    )

    try:
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=current_user.organization_id,
            app_id=application_id,
            event_type="INVENTORY_TOPOLOGY_ACCESSED",
            action=f"Accessed API inventory topology (cluster_by: {strategy})",
            user_id=current_user.id,
            actor_email=current_user.email,
            details={
                "application_id": str(application_id),
                "environment_id": str(environment_id) if environment_id else None,
                "cluster_by": strategy,
                "total_endpoints": result.total_endpoints,
                "total_edges": result.total_edges,
            },
        )
    except Exception:
        pass

    return result


# ==============================================================================
# B. GET /grouped
# ==============================================================================

@router.get(
    "/grouped",
    response_model=TopologyGraphResponse,
    summary="Get grouped API inventory",
    description="Returns API inventory structured by grouping strategy (resource, path, tag, or none).",
)
async def get_grouped_inventory(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    group_by: str = Query("resource", description="Grouping method: resource, path, tag, or none"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*INVENTORY_READ_ROLES)),
) -> TopologyGraphResponse:
    strategy = group_by.strip().lower()
    if strategy not in ALLOWED_GROUPING_STRATEGIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid group_by '{group_by}'. Supported values: {sorted(list(ALLOWED_GROUPING_STRATEGIES))}",
        )

    service = ApiInventoryMappingService(db=db, current_user=current_user)
    result = await service.build_topology_graph(
        application_id=application_id,
        environment_id=environment_id,
        cluster_by=strategy,
        db=db,
        current_user=current_user,
    )

    try:
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=current_user.organization_id,
            app_id=application_id,
            event_type="INVENTORY_GROUPED_ACCESSED",
            action=f"Accessed grouped API inventory (group_by: {strategy})",
            user_id=current_user.id,
            actor_email=current_user.email,
            details={
                "application_id": str(application_id),
                "environment_id": str(environment_id) if environment_id else None,
                "group_by": strategy,
                "cluster_count": len(result.clusters),
                "total_endpoints": result.total_endpoints,
            },
        )
    except Exception:
        pass

    return result


# ==============================================================================
# C. GET /endpoints/{endpoint_id}/lineage
# ==============================================================================

@router.get(
    "/endpoints/{endpoint_id}/lineage",
    response_model=EndpointLineageProfile,
    summary="Get endpoint data lineage profile",
    description="Returns incoming producers, outgoing consumers, evidence provenance, and orphan status for an endpoint.",
)
async def get_endpoint_lineage(
    endpoint_id: uuid.UUID,
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*INVENTORY_READ_ROLES)),
) -> EndpointLineageProfile:
    service = ApiInventoryMappingService(db=db, current_user=current_user)
    result = await service.get_endpoint_lineage(
        application_id=application_id,
        endpoint_id=endpoint_id,
        environment_id=environment_id,
        db=db,
        current_user=current_user,
    )

    try:
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=current_user.organization_id,
            app_id=application_id,
            event_type="INVENTORY_LINEAGE_ACCESSED",
            action=f"Accessed lineage for endpoint {endpoint_id}",
            user_id=current_user.id,
            actor_email=current_user.email,
            details={
                "application_id": str(application_id),
                "endpoint_id": str(endpoint_id),
                "incoming_count": result.total_incoming,
                "outgoing_count": result.total_outgoing,
                "is_orphan": result.is_orphan,
            },
        )
    except Exception:
        pass

    return result


# ==============================================================================
# D. GET /gaps
# ==============================================================================

@router.get(
    "/gaps",
    response_model=CoverageGapsReport,
    summary="Get API inventory coverage gaps",
    description="Returns inventory completeness findings: orphans, missing schemas, unassessed risks, and unauthenticated mutations.",
)
async def get_coverage_gaps(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*INVENTORY_READ_ROLES)),
) -> CoverageGapsReport:
    service = ApiInventoryMappingService(db=db, current_user=current_user)
    result = await service.detect_coverage_gaps(
        application_id=application_id,
        environment_id=environment_id,
        db=db,
        current_user=current_user,
    )

    try:
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=current_user.organization_id,
            app_id=application_id,
            event_type="INVENTORY_GAPS_ACCESSED",
            action="Accessed API inventory coverage gaps",
            user_id=current_user.id,
            actor_email=current_user.email,
            details={
                "application_id": str(application_id),
                "total_endpoints": result.total_endpoints_analyzed,
                "gap_count": len(result.findings),
                "gap_breakdown": result.gap_count_by_type,
            },
        )
    except Exception:
        pass

    return result


# ==============================================================================
# E. GET /testing-priorities
# ==============================================================================

@router.get(
    "/testing-priorities",
    response_model=TestingPriorityReport,
    summary="Get deterministic testing priority candidates",
    description="Returns ranked endpoints with deterministic scores (0-100), contributing signals, and security explanations.",
)
async def get_testing_priorities(
    application_id: uuid.UUID = Query(..., description="Target application ID"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Optional target environment ID"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*INVENTORY_READ_ROLES)),
) -> TestingPriorityReport:
    service = ApiInventoryMappingService(db=db, current_user=current_user)
    result = await service.calculate_testing_priorities(
        application_id=application_id,
        environment_id=environment_id,
        db=db,
        current_user=current_user,
    )

    try:
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=current_user.organization_id,
            app_id=application_id,
            event_type="INVENTORY_PRIORITIES_ACCESSED",
            action="Accessed API inventory testing priorities",
            user_id=current_user.id,
            actor_email=current_user.email,
            details={
                "application_id": str(application_id),
                "total_candidates": result.total_candidates,
            },
        )
    except Exception:
        pass

    return result

