import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, desc, or_
from sqlalchemy.orm import selectinload

from app.models.application import Application, ApplicationEnvironment
from app.models.scope_safety import ApplicationScopePolicy
from app.schemas.scope_safety import ScopeStatus, AuthorizationStatus
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from app.features.application_intelligence.application_profiling.validator import (
    PassiveTargetValidator,
    validate_app_metadata,
    TargetValidationError,
    MetadataValidationError,
    NormalizedTarget,
)


def evaluate_discovery_readiness(
    app: Application,
    scope_policy: Optional[ApplicationScopePolicy]
) -> Tuple[bool, str, List[str]]:
    """
    Passively evaluates whether an application meets prerequisites for Feature 2 discovery.
    Strictly read-only: zero HTTP requests, zero DNS resolution, zero database mutations.
    Returns (discovery_ready, profiling_status, missing_prerequisites).
    """
    now = datetime.now(timezone.utc)
    missing: List[str] = []

    # 1. Application is active and not archived
    if app.is_archived or (app.status or "").upper() != "ACTIVE":
        missing.append("Application must be active and not archived.")

    # 2. Target URL is valid HTTP/HTTPS and passes passive SSRF validation
    if not app.target_url or not isinstance(app.target_url, str) or not app.target_url.strip():
        missing.append("Target URL is missing.")
    else:
        try:
            PassiveTargetValidator.validate_and_normalize(app.target_url)
        except TargetValidationError as e:
            missing.append(f"Target URL is invalid: {str(e)}")
        except Exception:
            missing.append("Target URL is invalid.")

    # 3. At least one active environment exists (every persisted environment is active)
    if not app.environments or len(app.environments) == 0:
        missing.append("At least one active environment must be configured.")

    # 4. Scope policy exists and has scope_status = ACTIVE
    if not scope_policy:
        missing.append("Scope policy is missing.")
    else:
        # Check scope status: report if not ACTIVE (e.g. DRAFT, SUSPENDED, EXPIRED)
        if scope_policy.scope_status != ScopeStatus.ACTIVE.value:
            missing.append(f"Scope policy status is '{scope_policy.scope_status}', must be 'ACTIVE'.")

        # 5. Authorization has authorization_status = AUTHORIZED and is not expired
        if scope_policy.authorization_status != AuthorizationStatus.AUTHORIZED.value:
            missing.append(
                f"Testing authorization status is '{scope_policy.authorization_status}', must be 'AUTHORIZED'."
            )
        else:
            valid_until = scope_policy.valid_until
            if valid_until:
                if valid_until.tzinfo is None:
                    valid_until = valid_until.replace(tzinfo=timezone.utc)
                if valid_until < now:
                    missing.append("Testing authorization window has expired.")

        # 6. At least one permitted path exists
        if not scope_policy.permitted_paths or len(scope_policy.permitted_paths) == 0:
            missing.append("At least one permitted path must be explicitly configured.")

    is_ready = (len(missing) == 0)
    profiling_status = "DISCOVERY_READY" if is_ready else "UNPROFILED"
    return is_ready, profiling_status, missing


class ApplicationService:
    """
    Core service layer for application registration, profiling lifecycle,
    and passive readiness assessment.
    Enforces strict multi-tenant isolation and transactional integrity.
    """

    @classmethod
    async def register_application(
        cls,
        db: AsyncSession,
        name: str,
        target_url: str,
        org_id: uuid.UUID,
        user_id: Optional[uuid.UUID] = None,
        actor_email: Optional[str] = None,
        description: Optional[str] = None,
        environment_name: str = "staging",
        app_type: str = "WEB_APP",
        app_metadata: Optional[Dict[str, Any]] = None,
        permitted_paths: Optional[List[str]] = None,
        excluded_paths: Optional[List[str]] = None,
        rate_limit_rps: Optional[int] = None,
    ) -> Application:
        """
        Registers an application target with passive validation, default environment,
        and bootstrapped DRAFT scope policy under strict multi-tenant ownership.
        Transactional: rolls back all state if registration or audit event recording fails.
        """
        if not name or not isinstance(name, str) or len(name.strip()) < 2 or len(name.strip()) > 100:
            raise ValueError("Application name must be between 2 and 100 characters.")

        clean_name = name.strip()
        clean_desc = description.strip() if description and isinstance(description, str) else None
        clean_env_name = (environment_name or "staging").strip().lower()
        clean_app_type = (app_type or "WEB_APP").strip().upper()

        # Step 1: Passive Target Validation (Zero Network I/O)
        normalized: NormalizedTarget = PassiveTargetValidator.validate_and_normalize(target_url)

        # Step 2: Non-Secret Metadata Validation (Allowlist & Secret Pattern Scanning)
        clean_metadata: Dict[str, Any] = validate_app_metadata(app_metadata)

        try:
            # Step 3: Create Application
            new_app = Application(
                organization_id=org_id,
                name=clean_name,
                description=clean_desc,
                target_url=normalized.target_url,
                risk_score=0.0,
                status="ACTIVE",
                app_type=clean_app_type,
                profiling_status="UNPROFILED",
                discovery_ready=False,
                is_archived=False,
                archived_at=None,
                app_metadata=clean_metadata,
            )
            db.add(new_app)
            await db.flush()

            # Step 4: Create Default Environment
            env = ApplicationEnvironment(
                application_id=new_app.id,
                name=clean_env_name,
                base_url=normalized.base_url,
                env_type=clean_env_name,
            )
            db.add(env)
            await db.flush()

            # Step 5: Bootstrap Initial Scope Policy
            initial_permitted = permitted_paths if permitted_paths is not None else []
            initial_excluded = excluded_paths if excluded_paths is not None else ["/admin/*", "/logout", "/auth/reset-password"]
            initial_rate_limit = rate_limit_rps if rate_limit_rps is not None else 10

            scope_policy = ApplicationScopePolicy(
                organization_id=org_id,
                application_id=new_app.id,
                target_domain=normalized.host,
                base_url=normalized.base_url,
                permitted_paths=initial_permitted,
                excluded_paths=initial_excluded,
                scope_status="DRAFT",
                authorization_status="PENDING",
                rate_limit_rps=initial_rate_limit,
                max_concurrency=2,
                max_scan_duration_minutes=60,
                allowed_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                restricted_endpoint_patterns=["*/delete-account*", "*/purge*", "*/reset*"],
                require_synthetic_auth=True,
                allow_destructive=False,
            )
            db.add(scope_policy)
            await db.flush()

            # Step 6: Record APP_REGISTERED Audit Event
            await AuditEventRecorder.record_application_event(
                db=db,
                org_id=org_id,
                app_id=new_app.id,
                event_type="APP_REGISTERED",
                action="REGISTER_APPLICATION",
                user_id=user_id,
                actor_email=actor_email,
                details={
                    "name": new_app.name,
                    "target_url": new_app.target_url,
                    "app_type": new_app.app_type,
                    "environment_name": clean_env_name,
                    "profiling_status": "UNPROFILED",
                    "discovery_ready": False,
                }
            )

            await db.commit()
            return await cls.get_application(db, new_app.id, org_id)

        except Exception as exc:
            await db.rollback()
            raise exc

    @classmethod
    async def get_application(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
    ) -> Optional[Application]:
        """Fetch application scoped to organization with environments eagerly loaded."""
        query = (
            select(Application)
            .where(and_(Application.id == app_id, Application.organization_id == org_id))
            .options(selectinload(Application.environments))
        )
        res = await db.execute(query)
        return res.scalars().first()

    @classmethod
    async def get_readiness_status(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
    ) -> Tuple[bool, str, List[str]]:
        """
        Passively evaluates readiness for a persisted application and its scope policy.
        Zero DB mutations, zero network I/O.
        """
        app = await cls.get_application(db, app_id, org_id)
        if not app:
            raise ValueError(f"Application {app_id} not found.")

        scope_policy = await cls.get_scope_policy(db, app_id)
        return evaluate_discovery_readiness(app, scope_policy)

    @classmethod
    async def get_scope_policy(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
    ) -> Optional[ApplicationScopePolicy]:
        """Fetch the scope policy associated with an application."""
        scope_query = select(ApplicationScopePolicy).where(ApplicationScopePolicy.application_id == app_id)
        scope_res = await db.execute(scope_query)
        return scope_res.scalars().first()

    @classmethod
    async def list_applications(
        cls,
        db: AsyncSession,
        org_id: uuid.UUID,
        include_archived: bool = False,
        app_type: Optional[str] = None,
        search: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> List[Application]:
        """List applications belonging strictly to the authenticated organization."""
        filters = [Application.organization_id == org_id]
        if not include_archived:
            filters.append(Application.is_archived.is_(False))
        if app_type:
            filters.append(Application.app_type == app_type.strip().upper())
        if search:
            pattern = f"%{search.strip()}%"
            filters.append(or_(Application.name.ilike(pattern), Application.description.ilike(pattern)))

        query = (
            select(Application)
            .where(and_(*filters))
            .options(selectinload(Application.environments))
            .order_by(desc(Application.created_at))
            .offset(skip)
            .limit(limit)
        )
        res = await db.execute(query)
        return list(res.scalars().all())

    @classmethod
    async def update_application(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
        update_data: Dict[str, Any],
        user_id: Optional[uuid.UUID] = None,
        actor_email: Optional[str] = None,
    ) -> Optional[Application]:
        """
        Updates an application while enforcing tenant isolation and input validation.
        Server-controlled fields (organization_id, is_archived, archived_at, profiling_status, discovery_ready) are ignored.
        """
        app = await cls.get_application(db, app_id, org_id)
        if not app:
            return None

        disallowed_fields = {
            "organization_id", "is_archived", "archived_at",
            "profiling_status", "discovery_ready", "id", "created_at"
        }
        clean_updates = {k: v for k, v in update_data.items() if k not in disallowed_fields and v is not None}

        if "name" in clean_updates:
            name_val = clean_updates["name"]
            if not isinstance(name_val, str) or len(name_val.strip()) < 2 or len(name_val.strip()) > 100:
                raise ValueError("Application name must be between 2 and 100 characters.")
            app.name = name_val.strip()

        if "description" in clean_updates:
            desc_val = clean_updates["description"]
            app.description = desc_val.strip() if desc_val and isinstance(desc_val, str) else None

        if "app_type" in clean_updates:
            app.app_type = clean_updates["app_type"].strip().upper()

        if "target_url" in clean_updates:
            normalized = PassiveTargetValidator.validate_and_normalize(clean_updates["target_url"])
            app.target_url = normalized.target_url

        if "risk_score" in clean_updates:
            score = float(clean_updates["risk_score"])
            if not (0.0 <= score <= 100.0):
                raise ValueError("Risk score must be between 0.0 and 100.0.")
            app.risk_score = score

        if "status" in clean_updates:
            app.status = clean_updates["status"].strip().upper()

        if "app_metadata" in clean_updates:
            clean_meta = validate_app_metadata(clean_updates["app_metadata"])
            merged = dict(app.app_metadata or {})
            merged.update(clean_meta)
            app.app_metadata = merged

        app.updated_at = datetime.now(timezone.utc)

        # Record APP_UPDATED audit event
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=org_id,
            app_id=app.id,
            event_type="APP_UPDATED",
            action="UPDATE_APPLICATION",
            user_id=user_id,
            actor_email=actor_email,
            details={"updated_fields": list(clean_updates.keys()), "name": app.name}
        )

        await db.commit()
        return await cls.get_application(db, app.id, org_id)

    @classmethod
    async def archive_application(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
        user_id: Optional[uuid.UUID] = None,
        actor_email: Optional[str] = None,
    ) -> Optional[Application]:
        """
        Archives an application, suspends its scope policy, and records an audit event.
        Preserves historical twin observations, workflows, and test records.
        """
        app = await cls.get_application(db, app_id, org_id)
        if not app:
            return None

        now = datetime.now(timezone.utc)
        app.is_archived = True
        app.archived_at = now
        app.discovery_ready = False
        app.updated_at = now

        # Suspend associated scope policy
        scope_policy = await cls.get_scope_policy(db, app.id)
        if scope_policy:
            scope_policy.scope_status = "SUSPENDED"

        # Record APP_ARCHIVED audit event
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=org_id,
            app_id=app.id,
            event_type="APP_ARCHIVED",
            action="ARCHIVE_APPLICATION",
            user_id=user_id,
            actor_email=actor_email,
            details={"name": app.name, "archived_at": now.isoformat()}
        )

        await db.commit()
        return await cls.get_application(db, app.id, org_id)

    @classmethod
    async def restore_application(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
        user_id: Optional[uuid.UUID] = None,
        actor_email: Optional[str] = None,
    ) -> Optional[Application]:
        """
        Restores an archived application. Scope policy remains SUSPENDED (no auto-authorization).
        """
        app = await cls.get_application(db, app_id, org_id)
        if not app:
            return None

        now = datetime.now(timezone.utc)
        app.is_archived = False
        app.archived_at = None
        app.discovery_ready = False
        app.updated_at = now

        # Scope policy remains SUSPENDED; requires reauthorization via Feature 26
        scope_policy = await cls.get_scope_policy(db, app.id)
        if scope_policy:
            scope_policy.scope_status = "SUSPENDED"

        # Record APP_RESTORED audit event
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=org_id,
            app_id=app.id,
            event_type="APP_RESTORED",
            action="RESTORE_APPLICATION",
            user_id=user_id,
            actor_email=actor_email,
            details={"name": app.name, "restored_at": now.isoformat()}
        )

        await db.commit()
        return await cls.get_application(db, app.id, org_id)

    @classmethod
    async def purge_application(
        cls,
        db: AsyncSession,
        app_id: uuid.UUID,
        org_id: uuid.UUID,
        user_id: Optional[uuid.UUID] = None,
        actor_email: Optional[str] = None,
    ) -> bool:
        """
        Permanently removes an application and cascades deletion to child records.
        Records an APP_PURGED audit event prior to deletion.
        """
        app = await cls.get_application(db, app_id, org_id)
        if not app:
            return False

        app_name = app.name

        # Record APP_PURGED audit event before deletion
        await AuditEventRecorder.record_application_event(
            db=db,
            org_id=org_id,
            app_id=app.id,
            event_type="APP_PURGED",
            action="PURGE_APPLICATION",
            user_id=user_id,
            actor_email=actor_email,
            details={"name": app_name, "purged_app_id": str(app.id)}
        )

        # Explicitly delete child scope policy first to prevent foreign key null-out attempt
        scope_policy = await cls.get_scope_policy(db, app.id)
        if scope_policy:
            await db.delete(scope_policy)
            await db.flush()

        await db.delete(app)
        await db.commit()
        return True

