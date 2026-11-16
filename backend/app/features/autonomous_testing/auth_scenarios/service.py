import uuid
import logging
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models.user import User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

# Optional Feature 6 model
try:
    from app.features.application_intelligence.role_resource_mapping.models import (
        RoleResourceMapping,
    )
except ImportError:
    RoleResourceMapping = None

from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    AuthScenarioMatrixResponse,
    AuthScenarioSummaryResponse,
    ExpectedAccessDecision,
)
from app.features.autonomous_testing.auth_scenarios.generators import (
    UnauthenticatedScenarioGenerator,
    TokenIntegrityScenarioGenerator,
    BolaMatrixScenarioGenerator,
    BflaMatrixScenarioGenerator,
    TenantIsolationScenarioGenerator,
)

logger = logging.getLogger("phantom_x.auth_scenarios.service")


class AuthScenarioService:
    """
    Authentication & Authorization Scenario Service.
    Compiles systematic scenario matrices across discovered endpoints,
    categorizing unauthenticated, token tampering, BOLA, BFLA, and tenant isolation tests.
    Does not execute HTTP requests or perform active probes.
    """

    def __init__(self, db: AsyncSession, current_user: User):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id

    async def _verify_application(self, app_id: uuid.UUID) -> Application:
        stmt = select(Application).where(
            and_(
                Application.id == app_id,
                Application.organization_id == self.org_id,
            )
        )
        app = (await self.db.execute(stmt)).scalars().first()
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application {app_id} not found or does not belong to your organization.",
            )
        return app

    async def _get_environment_type(
        self, application_id: uuid.UUID, environment_id: Optional[uuid.UUID]
    ) -> Optional[str]:
        if not environment_id:
            return None
        stmt = select(ApplicationEnvironment).where(
            and_(
                ApplicationEnvironment.id == environment_id,
                ApplicationEnvironment.application_id == application_id,
            )
        )
        env = (await self.db.execute(stmt)).scalars().first()
        return env.env_type if env else None

    async def compile_matrix(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        archetypes: Optional[List[AuthScenarioArchetype]] = None,
    ) -> AuthScenarioMatrixResponse:
        app = await self._verify_application(application_id)
        env_type = await self._get_environment_type(application_id, environment_id)

        # 1. Fetch Discovered Endpoints
        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == self.org_id,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters))
        endpoints = list((await self.db.execute(ep_stmt)).scalars().all())

        if not endpoints:
            return AuthScenarioMatrixResponse(
                application_id=application_id,
                environment_id=environment_id,
                total_endpoints=0,
                total_scenarios=0,
                scenarios_by_archetype={},
                scenarios=[],
            )

        # 2. Fetch Feature 6 role mappings if available
        role_mappings = []
        if RoleResourceMapping is not None:
            try:
                rrm_stmt = select(RoleResourceMapping).where(
                    and_(
                        RoleResourceMapping.application_id == application_id,
                        RoleResourceMapping.organization_id == self.org_id,
                    )
                )
                role_mappings = list((await self.db.execute(rrm_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load role mappings in auth scenario compiler: {e}")

        # 3. Generate Scenarios across all Archetypes
        all_scenarios: List[AuthScenarioDefinition] = []

        for ep in endpoints:
            # A. Unauthenticated
            if not archetypes or AuthScenarioArchetype.UNAUTHENTICATED in archetypes:
                all_scenarios.extend(UnauthenticatedScenarioGenerator.generate(ep))

            # B. Token Integrity
            if not archetypes or AuthScenarioArchetype.TOKEN_INTEGRITY in archetypes:
                all_scenarios.extend(TokenIntegrityScenarioGenerator.generate(ep, environment_type=env_type))

            # C. BOLA
            if not archetypes or AuthScenarioArchetype.BOLA_IDOR in archetypes:
                all_scenarios.extend(BolaMatrixScenarioGenerator.generate(ep))

            # D. BFLA
            if not archetypes or AuthScenarioArchetype.BFLA_ELEVATION in archetypes:
                all_scenarios.extend(BflaMatrixScenarioGenerator.generate(ep, role_mappings=role_mappings))

            # E. Tenant Isolation
            if not archetypes or AuthScenarioArchetype.TENANT_ISOLATION in archetypes:
                all_scenarios.extend(TenantIsolationScenarioGenerator.generate(ep))

        # 4. Count by Archetype
        counts: Dict[str, int] = {}
        for s in all_scenarios:
            k = s.archetype.value if hasattr(s.archetype, "value") else str(s.archetype)
            counts[k] = counts.get(k, 0) + 1

        # 5. Audit Logging
        try:
            await AuditEventRecorder.record_application_event(
                db=self.db,
                org_id=self.org_id,
                app_id=application_id,
                event_type="AUTH_SCENARIO_MATRIX_COMPILED",
                action=f"Compiled AuthN/AuthZ scenario matrix ({len(all_scenarios)} scenarios)",
                user_id=self.user.id,
                actor_email=self.user.email,
                details={
                    "total_endpoints": len(endpoints),
                    "total_scenarios": len(all_scenarios),
                    "archetype_counts": counts,
                },
            )
        except Exception:
            pass

        return AuthScenarioMatrixResponse(
            application_id=application_id,
            environment_id=environment_id,
            total_endpoints=len(endpoints),
            total_scenarios=len(all_scenarios),
            scenarios_by_archetype=counts,
            scenarios=all_scenarios,
        )

    async def get_summary(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
    ) -> AuthScenarioSummaryResponse:
        matrix = await self.compile_matrix(
            application_id=application_id,
            environment_id=environment_id,
        )

        dec_counts: Dict[str, int] = {}
        public_count = 0
        protected_count = 0
        restricted_count = 0

        for s in matrix.scenarios:
            d = s.expected_decision.value if hasattr(s.expected_decision, "value") else str(s.expected_decision)
            dec_counts[d] = dec_counts.get(d, 0) + 1
            if s.expected_decision == ExpectedAccessDecision.PUBLIC:
                public_count += 1
            else:
                protected_count += 1

            if not s.is_environment_safe:
                restricted_count += 1

        return AuthScenarioSummaryResponse(
            application_id=application_id,
            total_endpoints=matrix.total_endpoints,
            total_scenarios=matrix.total_scenarios,
            archetype_counts=matrix.scenarios_by_archetype,
            decision_counts=dec_counts,
            public_endpoints_count=public_count,
            protected_endpoints_count=protected_count,
            environment_restricted_scenarios_count=restricted_count,
        )

    async def compile_candidates(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        max_candidates: int = 50,
    ) -> List[AuthScenarioDefinition]:
        """Provides candidate scenarios for consumption by Feature 7 Autonomous Test Planning."""
        matrix = await self.compile_matrix(
            application_id=application_id,
            environment_id=environment_id,
        )
        return matrix.scenarios[:max_candidates]
