import uuid
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint

try:
    from app.features.application_intelligence.workflow_discovery.models import DiscoveredWorkflow
except ImportError:
    DiscoveredWorkflow = None

try:
    from app.features.application_intelligence.role_resource_mapping.models import RoleResourceMapping
except ImportError:
    RoleResourceMapping = None

try:
    from app.features.application_intelligence.behavioral_digital_twin.models import (
        BehavioralTransition,
        BehavioralBaseline,
    )
except ImportError:
    BehavioralTransition = None
    BehavioralBaseline = None

logger = logging.getLogger("phantom_x.business_logic.context_aggregator")


@dataclass
class BusinessLogicContext:
    application: Application
    environment: Optional[ApplicationEnvironment] = None
    endpoints: List[DiscoveredEndpoint] = field(default_factory=list)
    relationships: List[ResourceRelationship] = field(default_factory=list)
    workflows: List[Any] = field(default_factory=list)
    role_mappings: List[Any] = field(default_factory=list)
    transitions: List[Any] = field(default_factory=list)


class BusinessLogicContextAggregator:
    """
    Assembles comprehensive application, workflow, lineage, and behavioral context
    required for evidence-grounded business logic scenario generation.
    Strictly read-only; executes zero network calls.
    """

    @classmethod
    async def aggregate(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        org_id: uuid.UUID,
        workflow_id: Optional[uuid.UUID] = None,
    ) -> Optional[BusinessLogicContext]:
        # 1. Fetch Application
        app_stmt = select(Application).where(
            and_(
                Application.id == application_id,
                Application.organization_id == org_id,
            )
        )
        app = (await db.execute(app_stmt)).scalars().first()
        if not app:
            return None

        # 2. Fetch Endpoints
        ep_stmt = select(DiscoveredEndpoint).where(
            and_(
                DiscoveredEndpoint.application_id == application_id,
                DiscoveredEndpoint.organization_id == org_id,
            )
        )
        endpoints = list((await db.execute(ep_stmt)).scalars().all())

        # 3. Fetch Resource Relationships (Lineage)
        rel_stmt = (
            select(ResourceRelationship)
            .join(DiscoveredEndpoint, ResourceRelationship.source_endpoint_id == DiscoveredEndpoint.id)
            .where(DiscoveredEndpoint.application_id == application_id)
        )
        relationships = list((await db.execute(rel_stmt)).scalars().all())

        # 4. Fetch Workflows (Feature 5)
        workflows = []
        if DiscoveredWorkflow is not None:
            wf_filters = [
                DiscoveredWorkflow.application_id == application_id,
                DiscoveredWorkflow.organization_id == org_id,
            ]
            if workflow_id:
                wf_filters.append(DiscoveredWorkflow.id == workflow_id)

            wf_stmt = select(DiscoveredWorkflow).where(and_(*wf_filters))
            workflows = list((await db.execute(wf_stmt)).scalars().all())

        # 5. Fetch Role Mappings (Feature 6)
        role_mappings = []
        if RoleResourceMapping is not None:
            try:
                rrm_stmt = select(RoleResourceMapping).where(
                    and_(
                        RoleResourceMapping.application_id == application_id,
                        RoleResourceMapping.organization_id == org_id,
                    )
                )
                role_mappings = list((await db.execute(rrm_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load role mappings: {e}")

        # 6. Fetch Behavioral Transitions (Feature 4)
        transitions = []
        if BehavioralTransition is not None:
            try:
                bt_stmt = select(BehavioralTransition).where(
                    BehavioralTransition.application_id == application_id
                )
                transitions = list((await db.execute(bt_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load behavioral transitions: {e}")

        return BusinessLogicContext(
            application=app,
            endpoints=endpoints,
            relationships=relationships,
            workflows=workflows,
            role_mappings=role_mappings,
            transitions=transitions,
        )
