import uuid
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.scope_safety import ApplicationScopePolicy
from app.features.application_intelligence.api_inventory_mapping.lineage_engine import (
    LineageEngine,
)
from app.features.application_intelligence.api_inventory_mapping.schemas import (
    LineageEdge,
)

# Optional Feature 4 models
try:
    from app.features.application_intelligence.behavioral_digital_twin.models import (
        BehavioralBaseline,
        BehavioralTransition,
        BehavioralAnomaly,
    )
except ImportError:
    BehavioralBaseline = None
    BehavioralTransition = None
    BehavioralAnomaly = None

# Optional Feature 5 model
try:
    from app.features.application_intelligence.workflow_discovery.models import (
        DiscoveredWorkflow,
    )
except ImportError:
    DiscoveredWorkflow = None

# Optional Feature 6 model
try:
    from app.features.application_intelligence.role_resource_mapping.models import (
        RoleResourceMapping,
    )
except ImportError:
    RoleResourceMapping = None

logger = logging.getLogger("phantom_x.planning.context_aggregator")


@dataclass
class PlanningContext:
    __test__ = False
    application: Application
    environment: Optional[ApplicationEnvironment] = None
    endpoints: List[DiscoveredEndpoint] = field(default_factory=list)
    lineage_edges: List[LineageEdge] = field(default_factory=list)
    behavioral_transitions: List[Any] = field(default_factory=list)
    behavioral_anomalies: List[Any] = field(default_factory=list)
    workflows: List[Any] = field(default_factory=list)
    role_mappings: List[Any] = field(default_factory=list)
    scope_policy: Optional[ApplicationScopePolicy] = None


class ContextAggregator:
    """
    Collects and correlates factual context across Features 1-6 for an application.
    Gracefully handles missing or incomplete feature data without fabricating data.
    """

    @classmethod
    async def collect_context(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        organization_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
    ) -> PlanningContext:
        # 1. Feature 1: Application
        app_stmt = select(Application).where(
            and_(
                Application.id == application_id,
                Application.organization_id == organization_id,
            )
        )
        app = (await db.execute(app_stmt)).scalars().first()
        if not app:
            raise ValueError(f"Application {application_id} not found for organization {organization_id}")

        env = None
        if environment_id:
            env_stmt = select(ApplicationEnvironment).where(
                and_(
                    ApplicationEnvironment.id == environment_id,
                    ApplicationEnvironment.application_id == application_id,
                )
            )
            env = (await db.execute(env_stmt)).scalars().first()

        # 2. Feature 2: Discovered Endpoints
        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == organization_id,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters))
        endpoints = list((await db.execute(ep_stmt)).scalars().all())

        # 3. Feature 4: Behavioral Transitions and Anomalies (graceful)
        transitions = []
        anomalies = []
        if BehavioralTransition is not None:
            try:
                bt_stmt = select(BehavioralTransition).where(
                    and_(
                        BehavioralTransition.application_id == application_id,
                        BehavioralTransition.organization_id == organization_id,
                    )
                )
                transitions = list((await db.execute(bt_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load behavioral transitions: {e}")

        if BehavioralAnomaly is not None:
            try:
                ba_stmt = select(BehavioralAnomaly).where(
                    and_(
                        BehavioralAnomaly.application_id == application_id,
                        BehavioralAnomaly.organization_id == organization_id,
                    )
                )
                anomalies = list((await db.execute(ba_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load behavioral anomalies: {e}")

        # 4. Feature 5: Workflows (graceful)
        workflows = []
        if DiscoveredWorkflow is not None:
            try:
                wf_stmt = select(DiscoveredWorkflow).where(
                    and_(
                        DiscoveredWorkflow.application_id == application_id,
                        DiscoveredWorkflow.organization_id == organization_id,
                    )
                )
                workflows = list((await db.execute(wf_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load workflows: {e}")

        # 5. Feature 6: Role Resource Mappings (graceful)
        role_mappings = []
        if RoleResourceMapping is not None:
            try:
                rrm_stmt = select(RoleResourceMapping).where(
                    and_(
                        RoleResourceMapping.application_id == application_id,
                        RoleResourceMapping.organization_id == organization_id,
                    )
                )
                role_mappings = list((await db.execute(rrm_stmt)).scalars().all())
            except Exception as e:
                logger.debug(f"Could not load role resource mappings: {e}")

        # 6. Feature 3: Parameter Lineage
        lineage_edges = []
        if endpoints:
            try:
                lineage_edges = LineageEngine.build_complete_lineage(
                    endpoints,
                    behavioral_transitions=transitions,
                    workflows=workflows,
                )
            except Exception as e:
                logger.debug(f"Could not calculate parameter lineage: {e}")

        # 7. Feature 26: Application Scope Policy (graceful)
        scope_policy = None
        try:
            sp_stmt = select(ApplicationScopePolicy).where(
                and_(
                    ApplicationScopePolicy.application_id == application_id,
                    ApplicationScopePolicy.organization_id == organization_id,
                )
            )
            scope_policy = (await db.execute(sp_stmt)).scalars().first()
        except Exception as e:
            logger.debug(f"Could not load scope policy: {e}")

        return PlanningContext(
            application=app,
            environment=env,
            endpoints=endpoints,
            lineage_edges=lineage_edges,
            behavioral_transitions=transitions,
            behavioral_anomalies=anomalies,
            workflows=workflows,
            role_mappings=role_mappings,
            scope_policy=scope_policy,
        )
