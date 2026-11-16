import uuid
import os
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
    Query,
    UploadFile,
    File,
    Form,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from app.models.application import Application, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from shared.contracts.models import EndpointResponse, EndpointCreate
from shared.enums.common import (
    UserRole,
    HttpMethod,
    EndpointRiskLevel,
    DiscoveryStatus,
    DiscoverySource,
)
from app.schemas.discovery import (
    SpecificationUploadResponse,
    SpecificationUrlRequest,
    SpecificationSummaryResponse,
    DiscoveryCrawlRequest,
    DiscoveryCrawlResponse,
    EndpointUpdateRequest,
    EndpointDecommissionResponse,
    ResourceRelationshipResponse,
)
from app.features.application_intelligence.api_discovery.service import DiscoveryApiService
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from app.features.security_operations.audit_logs.schemas import AuditStatus

router = APIRouter()

ALLOWED_SPEC_EXTENSIONS = (".json", ".yaml", ".yml", ".har")
MAX_SPEC_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


# ==============================================================================
# 1. SPECIFICATION INGESTION APIS
# ==============================================================================

@router.post(
    "/specifications/upload",
    response_model=SpecificationUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_specification(
    application_id: uuid.UUID = Form(..., description="Target application ID"),
    file: UploadFile = File(..., description="OpenAPI, Postman, or HAR specification file"),
    environment_id: Optional[uuid.UUID] = Form(None, description="Optional target environment ID"),
    spec_type: Optional[str] = Form(None, description="Optional explicit specification type"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Upload and parse an API specification or traffic capture file (OpenAPI v2/v3, Postman Collection, HAR).
    Derives organization ID strictly from the authenticated token context.
    """
    filename = (file.filename or "").lower()
    if not any(filename.endswith(ext) for ext in ALLOWED_SPEC_EXTENSIONS):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file format for '{file.filename}'. Supported formats: {ALLOWED_SPEC_EXTENSIONS}",
        )

    try:
        content_bytes = await file.read()
    except Exception as read_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read uploaded file: {read_err}",
        ) from read_err

    if len(content_bytes) > MAX_SPEC_FILE_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size of 10MB ({len(content_bytes)} bytes).",
        )

    if not content_bytes or len(content_bytes.strip()) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    return await DiscoveryApiService.ingest_specification(
        db=db,
        current_user=current_user,
        application_id=application_id,
        raw_content=content_bytes,
        environment_id=environment_id,
        spec_type=spec_type,
    )


@router.post(
    "/specifications/url",
    response_model=SpecificationUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_specification_url(
    req: SpecificationUrlRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Safely fetch and ingest an API specification from an authorized remote URL.
    Enforces Feature 26 scope policies, target authorization, and SSRF network protections.
    """
    return await DiscoveryApiService.fetch_and_ingest_url(
        db=db,
        current_user=current_user,
        application_id=req.application_id,
        source_url=req.source_url,
        environment_id=req.environment_id,
        spec_type=req.spec_type,
    )


@router.get(
    "/specifications",
    response_model=List[SpecificationSummaryResponse],
)
async def list_specifications(
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    app_id: Optional[uuid.UUID] = Query(None, description="Alias for application_id"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    List specifications belonging strictly to the authenticated organization.
    Returns metadata only without exposing raw secrets or credentials.
    """
    effective_app_id = application_id or app_id
    if effective_app_id:
        app_res = await db.execute(
            select(Application).where(
                Application.id == effective_app_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        if not app_res.scalars().first():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application not found")

    query = select(ApiSpecification).where(
        ApiSpecification.organization_id == current_user.organization_id
    )
    if effective_app_id:
        query = query.where(ApiSpecification.application_id == effective_app_id)

    query = query.order_by(desc(ApiSpecification.created_at), desc(ApiSpecification.id)).offset(skip).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()


# ==============================================================================
# 2. RUNTIME DISCOVERY APIS
# ==============================================================================

@router.post(
    "/crawl",
    response_model=DiscoveryCrawlResponse,
    status_code=status.HTTP_200_OK,
)
async def trigger_runtime_crawl(
    crawl_in: DiscoveryCrawlRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Initiate controlled runtime endpoint discovery for an authorized application.
    Enforces Feature 26 scope policies, rate limits, concurrency control, and SSRF boundaries.
    """
    return await DiscoveryApiService.trigger_crawl(
        db=db,
        current_user=current_user,
        application_id=crawl_in.application_id,
        environment_id=crawl_in.environment_id,
        seed_paths=crawl_in.seed_paths,
        max_requests=crawl_in.max_requests or 100,
        max_redirects=crawl_in.max_redirects if crawl_in.max_redirects is not None else 3,
        timeout_seconds=crawl_in.timeout_seconds or 5.0,
    )


@router.get(
    "/jobs/{job_id}",
    response_model=DiscoveryCrawlResponse,
)
async def get_discovery_job_status(
    job_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
):
    """
    Retrieve discovery job status and observation metrics.
    Tenant-isolated: jobs belonging to another organization return 404.
    """
    job = DiscoveryApiService.get_job(current_user.organization_id, job_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Discovery job {job_id} not found",
        )

    return DiscoveryCrawlResponse(
        job_id=job.job_id,
        status=job.status.value,
        application_id=job.application_id,
        environment_id=job.environment_id,
        request_count=job.request_count,
        discovered_endpoint_count=job.discovered_endpoint_count,
        blocked_request_count=job.blocked_request_count,
        error_count=job.error_count,
        started_at=job.started_at,
        completed_at=job.completed_at,
        scope_rejections=[
            {
                "url": r.url,
                "method": r.method,
                "violation_category": r.violation_category,
                "reason": r.reason,
                "timestamp": r.timestamp.isoformat(),
            }
            for r in job.scope_rejections
        ],
    )


# ==============================================================================
# 3. ENDPOINT INVENTORY APIS
# ==============================================================================

@router.get("/endpoints", response_model=List[EndpointResponse])
async def list_discovered_endpoints(
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    app_id: Optional[uuid.UUID] = Query(None, description="Alias for application_id"),
    environment_id: Optional[uuid.UUID] = Query(None, description="Filter by environment ID"),
    method: Optional[HttpMethod] = Query(None, description="Filter by HTTP method"),
    risk_level: Optional[EndpointRiskLevel] = Query(None, description="Filter by risk level"),
    auth_required: Optional[bool] = Query(None, description="Filter by auth required"),
    discovery_source: Optional[str] = Query(None, description="Filter by discovery source"),
    discovery_status: Optional[str] = Query(None, description="Filter by discovery status"),
    search: Optional[str] = Query(None, description="Search path or normalized_path"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Query discovered endpoint inventory with filtering, pagination, and multi-tenant isolation.
    """
    effective_app_id = application_id or app_id
    if effective_app_id:
        app_res = await db.execute(
            select(Application).where(
                Application.id == effective_app_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        if not app_res.scalars().first():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application not found")

    query = select(DiscoveredEndpoint).where(
        DiscoveredEndpoint.organization_id == current_user.organization_id
    )

    if effective_app_id:
        query = query.where(DiscoveredEndpoint.application_id == effective_app_id)
    if environment_id:
        query = query.where(DiscoveredEndpoint.environment_id == environment_id)
    if method:
        query = query.where(DiscoveredEndpoint.method == method)
    if risk_level:
        query = query.where(DiscoveredEndpoint.risk_level == risk_level)
    if auth_required is not None:
        query = query.where(DiscoveredEndpoint.auth_required == auth_required)
    if discovery_source:
        query = query.where(DiscoveredEndpoint.discovery_source == discovery_source)
    if discovery_status:
        query = query.where(DiscoveredEndpoint.discovery_status == discovery_status)
    if search:
        search_pattern = f"%{search.strip()}%"
        query = query.where(
            DiscoveredEndpoint.path.ilike(search_pattern) | DiscoveredEndpoint.normalized_path.ilike(search_pattern)
        )

    query = query.order_by(
        DiscoveredEndpoint.normalized_path.asc(),
        DiscoveredEndpoint.method.asc(),
        DiscoveredEndpoint.id.asc(),
    ).offset(skip).limit(limit)

    result = await db.execute(query)
    return result.scalars().all()


@router.get("/endpoints/{endpoint_id}", response_model=EndpointResponse)
async def get_endpoint_detail(
    endpoint_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Retrieve full endpoint details.
    Tenant isolation enforced: accessing an endpoint belonging to another organization returns 404.
    """
    query = select(DiscoveredEndpoint).where(
        DiscoveredEndpoint.id == endpoint_id,
        DiscoveredEndpoint.organization_id == current_user.organization_id,
    )
    result = await db.execute(query)
    endpoint = result.scalars().first()
    if not endpoint:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

    return endpoint


@router.patch("/endpoints/{endpoint_id}", response_model=EndpointResponse)
async def update_endpoint_metadata(
    endpoint_id: uuid.UUID,
    endpoint_update: EndpointUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Update editable endpoint metadata.
    Ownership fields (organization_id, application_id) and automated scoring are immutable.
    """
    query = select(DiscoveredEndpoint).where(
        DiscoveredEndpoint.id == endpoint_id,
        DiscoveredEndpoint.organization_id == current_user.organization_id,
    )
    result = await db.execute(query)
    endpoint = result.scalars().first()
    if not endpoint:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

    if endpoint_update.auth_required is not None:
        endpoint.auth_required = endpoint_update.auth_required
    if endpoint_update.risk_level is not None:
        endpoint.risk_level = endpoint_update.risk_level
    if endpoint_update.parameters is not None:
        endpoint.parameters = endpoint_update.parameters
    if endpoint_update.response_codes is not None:
        endpoint.response_codes = endpoint_update.response_codes
    if endpoint_update.raw_metadata is not None:
        meta = dict(endpoint.raw_metadata or {})
        meta.update(endpoint_update.raw_metadata)
        endpoint.raw_metadata = meta

    await db.commit()
    await db.refresh(endpoint)

    try:
        await AuditEventRecorder.record_security_testing_event(
            db=db,
            org_id=current_user.organization_id,
            event_type="ENDPOINT_METADATA_UPDATED",
            action=f"Updated endpoint {endpoint.method.value} {endpoint.normalized_path}",
            app_id=endpoint.application_id,
            status=AuditStatus.SUCCESS,
            details={
                "endpoint_id": str(endpoint.id),
                "updated_fields": list(endpoint_update.model_dump(exclude_unset=True).keys()),
            },
        )
    except Exception:
        pass

    return endpoint


@router.delete("/endpoints/{endpoint_id}", response_model=EndpointDecommissionResponse)
async def decommission_endpoint(
    endpoint_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Soft-decommission an endpoint from the active attack surface.
    Never physically deletes database rows, preserving downstream foreign key references.
    """
    query = select(DiscoveredEndpoint).where(
        DiscoveredEndpoint.id == endpoint_id,
        DiscoveredEndpoint.organization_id == current_user.organization_id,
    )
    result = await db.execute(query)
    endpoint = result.scalars().first()
    if not endpoint:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

    endpoint.discovery_status = DiscoveryStatus.DEPRECATED.value
    endpoint.confidence_score = 0.0
    meta = dict(endpoint.raw_metadata or {})
    meta["decommissioned"] = True
    meta["decommissioned_at"] = datetime.now(timezone.utc).isoformat()
    meta["decommissioned_by"] = str(current_user.id)
    endpoint.raw_metadata = meta

    await db.commit()
    await db.refresh(endpoint)

    try:
        await AuditEventRecorder.record_security_testing_event(
            db=db,
            org_id=current_user.organization_id,
            event_type="ENDPOINT_DECOMMISSIONED",
            action=f"Soft decommissioned endpoint {endpoint.method.value} {endpoint.normalized_path}",
            app_id=endpoint.application_id,
            status=AuditStatus.SUCCESS,
            details={
                "endpoint_id": str(endpoint.id),
                "normalized_path": endpoint.normalized_path,
                "method": endpoint.method.value,
            },
        )
    except Exception:
        pass

    return EndpointDecommissionResponse(
        status="DECOMMISSIONED",
        id=endpoint.id,
        discovery_status=endpoint.discovery_status,
        message="Endpoint successfully decommissioned without physical record deletion.",
    )


# ==============================================================================
# 4. RESOURCE RELATIONSHIPS API
# ==============================================================================

@router.get("/relationships", response_model=List[ResourceRelationshipResponse])
async def list_resource_relationships(
    application_id: Optional[uuid.UUID] = Query(None, description="Filter by application ID"),
    app_id: Optional[uuid.UUID] = Query(None, description="Alias for application_id"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Retrieve discovered resource hierarchy and relationships for an authorized application.
    Multi-tenant isolation enforced: cannot inspect relationships belonging to other organizations.
    """
    effective_app_id = application_id or app_id
    if effective_app_id:
        app_res = await db.execute(
            select(Application).where(
                Application.id == effective_app_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        if not app_res.scalars().first():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application not found")

    query = (
        select(ResourceRelationship)
        .join(Application, ResourceRelationship.application_id == Application.id)
        .where(Application.organization_id == current_user.organization_id)
    )

    if effective_app_id:
        query = query.where(ResourceRelationship.application_id == effective_app_id)

    query = query.order_by(
        ResourceRelationship.source_resource.asc(),
        ResourceRelationship.target_resource.asc(),
        ResourceRelationship.id.asc(),
    ).offset(skip).limit(limit)

    result = await db.execute(query)
    return result.scalars().all()


# ==============================================================================
# 5. LEGACY BACKWARD-COMPATIBLE STUBS
# ==============================================================================

@router.post("/endpoints", response_model=EndpointResponse, status_code=status.HTTP_201_CREATED)
async def record_endpoint_legacy(
    endpoint_in: EndpointCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """Hardened legacy endpoint creation with tenant isolation."""
    result = await db.execute(
        select(Application).where(
            Application.id == endpoint_in.application_id,
            Application.organization_id == current_user.organization_id,
        )
    )
    app_obj = result.scalars().first()
    if not app_obj:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target application not found")

    new_endpoint = DiscoveredEndpoint(
        organization_id=current_user.organization_id,
        application_id=endpoint_in.application_id,
        path=endpoint_in.path,
        normalized_path=endpoint_in.path,
        method=endpoint_in.method,
        auth_required=endpoint_in.auth_required if endpoint_in.auth_required is not None else True,
        parameters=[p.model_dump() if hasattr(p, "model_dump") else p for p in endpoint_in.parameters],
        response_codes=endpoint_in.response_codes,
        risk_level=endpoint_in.risk_level,
        raw_metadata={},
    )
    db.add(new_endpoint)
    await db.commit()
    await db.refresh(new_endpoint)
    return new_endpoint


@router.post("/trigger", status_code=status.HTTP_202_ACCEPTED)
async def trigger_endpoint_discovery_legacy(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """Hardened legacy discovery trigger with tenant isolation."""
    result = await db.execute(
        select(Application).where(
            Application.id == app_id,
            Application.organization_id == current_user.organization_id,
        )
    )
    app_obj = result.scalars().first()
    if not app_obj:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application not found")

    return {
        "status": "DISCOVERY_SCHEDULED",
        "application_id": str(app_id),
        "target_url": app_obj.target_url,
        "message": "Discovery Agent task scheduled successfully.",
    }
