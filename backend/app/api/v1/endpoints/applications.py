import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.api.deps import get_current_user, require_role
from app.models.user import User
from app.models.application import Application
from app.models.scope_safety import ApplicationScopePolicy
from shared.enums.common import UserRole
from app.schemas.application import (
    ApplicationRegisterRequest,
    ApplicationUpdateRequest,
    ApplicationResponse,
    ApplicationEnvironmentResponse,
    ScopePolicySummaryResponse,
    DiscoveryReadinessResponse,
    ApplicationArchiveResponse,
    ApplicationPurgeResponse,
)
from app.features.application_intelligence.application_profiling import (
    ApplicationService,
    TargetValidationError,
    MetadataValidationError,
)

router = APIRouter()
admin_router = APIRouter()


def _to_application_response(
    app: Application,
    scope_policy: Optional[ApplicationScopePolicy] = None
) -> ApplicationResponse:
    """Helper to convert Application ORM object to ApplicationResponse schema."""
    envs = []
    try:
        if hasattr(app, "environments") and app.environments:
            envs = [
                ApplicationEnvironmentResponse(
                    id=e.id,
                    name=e.name,
                    base_url=e.base_url,
                    env_type=e.env_type,
                )
                for e in app.environments
            ]
    except Exception:
        envs = []

    scope_summary = None
    if scope_policy:
        scope_summary = ScopePolicySummaryResponse(
            scope_status=scope_policy.scope_status,
            authorization_status=scope_policy.authorization_status,
            target_domain=scope_policy.target_domain,
            permitted_paths=scope_policy.permitted_paths or [],
        )

    return ApplicationResponse(
        id=app.id,
        organization_id=app.organization_id,
        name=app.name,
        description=app.description,
        target_url=app.target_url,
        app_type=app.app_type,
        profiling_status=app.profiling_status,
        discovery_ready=app.discovery_ready,
        risk_score=app.risk_score,
        status=app.status,
        is_archived=app.is_archived,
        archived_at=app.archived_at,
        app_metadata=app.app_metadata or {},
        environments=envs,
        scope_policy=scope_summary,
        created_at=app.created_at,
        updated_at=app.updated_at,
    )


@router.get("/", response_model=List[ApplicationResponse])
async def list_applications(
    include_archived: bool = Query(False, description="Include archived applications"),
    app_type: Optional[str] = Query(None, description="Filter by app_type"),
    search: Optional[str] = Query(None, description="Search by name or description"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    List applications belonging exclusively to the authenticated user's organization.
    Multi-tenant isolation enforced: users cannot see applications of other organizations.
    """
    apps = await ApplicationService.list_applications(
        db=db,
        org_id=current_user.organization_id,
        include_archived=include_archived,
        app_type=app_type,
        search=search,
        skip=skip,
        limit=limit,
    )
    return [_to_application_response(a) for a in apps]


@router.post("/", response_model=ApplicationResponse, status_code=status.HTTP_201_CREATED)
async def register_application(
    app_in: ApplicationRegisterRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Register a new application target under authorized security boundaries.
    Organization ID is strictly derived from the authenticated token context.
    Client-supplied organization IDs are ignored.
    """
    try:
        new_app = await ApplicationService.register_application(
            db=db,
            name=app_in.name,
            target_url=app_in.target_url,
            org_id=current_user.organization_id,
            user_id=current_user.id,
            actor_email=current_user.email,
            description=app_in.description,
            environment_name=app_in.environment_name,
            app_type=app_in.app_type,
            app_metadata=app_in.app_metadata,
            permitted_paths=app_in.permitted_paths,
            excluded_paths=app_in.excluded_paths,
            rate_limit_rps=app_in.rate_limit_per_second,
        )
    except (TargetValidationError, MetadataValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    scope_policy = await ApplicationService.get_scope_policy(db, new_app.id)
    return _to_application_response(new_app, scope_policy)


@router.get("/{app_id}", response_model=ApplicationResponse)
async def get_application(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Retrieve application details, environments, and scope status.
    Enforces strict multi-tenant organization boundary.
    """
    app_obj = await ApplicationService.get_application(
        db=db,
        app_id=app_id,
        org_id=current_user.organization_id,
    )
    if not app_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    scope_policy = await ApplicationService.get_scope_policy(db, app_obj.id)
    return _to_application_response(app_obj, scope_policy)


@router.put("/{app_id}", response_model=ApplicationResponse)
async def update_application(
    app_id: uuid.UUID,
    app_update: ApplicationUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
):
    """
    Update application profiling information and non-secret metadata.
    Enforces organization ownership and input validation.
    """
    update_data = app_update.model_dump(exclude_unset=True)
    try:
        updated_app = await ApplicationService.update_application(
            db=db,
            app_id=app_id,
            org_id=current_user.organization_id,
            update_data=update_data,
            user_id=current_user.id,
            actor_email=current_user.email,
        )
    except (TargetValidationError, MetadataValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if not updated_app:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    scope_policy = await ApplicationService.get_scope_policy(db, updated_app.id)
    return _to_application_response(updated_app, scope_policy)


@router.get("/{app_id}/readiness", response_model=DiscoveryReadinessResponse)
async def get_discovery_readiness(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Passively evaluate the six discovery readiness criteria.
    Read-only: zero network I/O, zero DNS resolution, zero database mutations.
    """
    try:
        is_ready, profiling_status, missing = await ApplicationService.get_readiness_status(
            db=db,
            app_id=app_id,
            org_id=current_user.organization_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        ) from exc

    return DiscoveryReadinessResponse(
        application_id=app_id,
        discovery_ready=is_ready,
        profiling_status=profiling_status,
        missing_prerequisites=missing,
    )


@router.post("/{app_id}/archive", response_model=ApplicationArchiveResponse)
async def archive_application(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER)),
):
    """
    Soft-delete / archive an application and suspend its scope policy.
    Historical twin observations, workflows, and test records are preserved.
    """
    app_obj = await ApplicationService.archive_application(
        db=db,
        app_id=app_id,
        org_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
    )
    if not app_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    return ApplicationArchiveResponse(
        application_id=app_obj.id,
        is_archived=app_obj.is_archived,
        archived_at=app_obj.archived_at,
        message="Application successfully archived and scope suspended.",
    )


@router.post("/{app_id}/restore", response_model=ApplicationArchiveResponse)
async def restore_application(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER)),
):
    """
    Restore an archived application. Scope policy remains SUSPENDED;
    does not reactivate scope authorization or permitted paths automatically.
    """
    app_obj = await ApplicationService.restore_application(
        db=db,
        app_id=app_id,
        org_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
    )
    if not app_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    return ApplicationArchiveResponse(
        application_id=app_obj.id,
        is_archived=app_obj.is_archived,
        archived_at=app_obj.archived_at,
        message="Application restored. Scope policy remains suspended until reauthorized.",
    )


@router.delete("/{app_id}", response_model=ApplicationArchiveResponse)
async def delete_application_alias(
    app_id: uuid.UUID,
    permanent: Optional[bool] = Query(False, description="Permanent delete parameter is prohibited"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.SECURITY_ENGINEER)),
):
    """
    Soft-delete / archive alias for application.
    Permanent purge cannot be triggered via query parameter or alternate route.
    """
    if permanent:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permanent purge cannot be triggered via query parameter. Use DELETE /api/v1/admin/applications/{app_id}/purge with ADMIN privileges.",
        )

    app_obj = await ApplicationService.archive_application(
        db=db,
        app_id=app_id,
        org_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
    )
    if not app_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    return ApplicationArchiveResponse(
        application_id=app_obj.id,
        is_archived=app_obj.is_archived,
        archived_at=app_obj.archived_at,
        message="Application successfully archived and scope suspended.",
    )


@admin_router.delete("/{app_id}/purge", response_model=ApplicationPurgeResponse)
async def purge_application(
    app_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
):
    """
    Permanently purge an application and cascading child records.
    Strictly restricted to ADMIN role and organization ownership.
    """
    purged = await ApplicationService.purge_application(
        db=db,
        app_id=app_id,
        org_id=current_user.organization_id,
        user_id=current_user.id,
        actor_email=current_user.email,
    )
    if not purged:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )

    return ApplicationPurgeResponse(
        application_id=app_id,
        purged=True,
        message="Application and associated records permanently purged.",
    )
