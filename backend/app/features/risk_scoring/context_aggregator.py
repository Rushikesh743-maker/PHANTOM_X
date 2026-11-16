import uuid
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.vulnerability import Vulnerability, Evidence
from app.models.attack_chain import AttackChain

try:
    from app.features.application_intelligence.workflow_discovery.models import DiscoveredWorkflow
except ImportError:
    DiscoveredWorkflow = None

try:
    from app.features.application_intelligence.behavioral_digital_twin.models import BehavioralAnomaly
except ImportError:
    BehavioralAnomaly = None

logger = logging.getLogger("phantom_x.risk_scoring.context_aggregator")


@dataclass
class RiskScoringContext:
    application: Application
    environment: Optional[ApplicationEnvironment] = None
    vulnerabilities: List[Tuple[Vulnerability, Optional[Evidence]]] = field(default_factory=list)
    endpoints_by_id: Dict[uuid.UUID, DiscoveredEndpoint] = field(default_factory=dict)
    relationships: List[ResourceRelationship] = field(default_factory=list)
    workflows: List[Any] = field(default_factory=list)
    attack_chains: List[AttackChain] = field(default_factory=list)
    anomalies: List[Any] = field(default_factory=list)


class RiskContextAggregator:
    """
    Gathers multi-dimensional security evidence across Features 1–11
    to feed the deterministic risk scoring engine.
    Strictly passive and tenant-isolated; makes zero outbound network requests.
    """

    @classmethod
    async def aggregate(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        org_id: uuid.UUID,
        scan_id: Optional[uuid.UUID] = None,
    ) -> Optional[RiskScoringContext]:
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

        # 2. Fetch Vulnerabilities with outer join on Evidence
        vuln_stmt = (
            select(Vulnerability, Evidence)
            .outerjoin(Evidence, Vulnerability.id == Evidence.vulnerability_id)
            .where(
                and_(
                    Vulnerability.application_id == application_id,
                    Vulnerability.organization_id == org_id,
                )
            )
        )
        if scan_id:
            vuln_stmt = vuln_stmt.where(Vulnerability.scan_id == scan_id)

        vuln_rows = (await db.execute(vuln_stmt)).all()

        # Deduplicate vulnerabilities while pairing with primary evidence
        vuln_map: Dict[uuid.UUID, Tuple[Vulnerability, Optional[Evidence]]] = {}
        for v, ev in vuln_rows:
            if v.id not in vuln_map or (ev is not None and bool(ev.proof_data)):
                vuln_map[v.id] = (v, ev)

        # 3. Fetch Discovered Endpoints
        ep_stmt = select(DiscoveredEndpoint).where(
            and_(
                DiscoveredEndpoint.application_id == application_id,
                DiscoveredEndpoint.organization_id == org_id,
            )
        )
        endpoints = list((await db.execute(ep_stmt)).scalars().all())
        ep_by_id = {ep.id: ep for ep in endpoints}

        # 4. Fetch Resource Relationships (Feature 3 Lineage)
        rel_stmt = select(ResourceRelationship).where(
            ResourceRelationship.application_id == application_id
        )
        relationships = list((await db.execute(rel_stmt)).scalars().all())

        # 5. Fetch Workflows (Feature 5)
        workflows = []
        if DiscoveredWorkflow is not None:
            wf_stmt = select(DiscoveredWorkflow).where(
                and_(
                    DiscoveredWorkflow.application_id == application_id,
                    DiscoveredWorkflow.organization_id == org_id,
                )
            )
            workflows = list((await db.execute(wf_stmt)).scalars().all())

        # 6. Fetch Attack Chains (Feature 9)
        ac_stmt = select(AttackChain).where(AttackChain.application_id == application_id)
        if scan_id:
            ac_stmt = ac_stmt.where(AttackChain.scan_id == scan_id)
        attack_chains = list((await db.execute(ac_stmt)).scalars().all())

        # 7. Fetch Behavioral Anomalies (Feature 4, optional)
        anomalies = []
        if BehavioralAnomaly is not None:
            try:
                anom_stmt = select(BehavioralAnomaly).where(
                    BehavioralAnomaly.application_id == application_id
                )
                anomalies = list((await db.execute(anom_stmt)).scalars().all())
            except Exception as e:
                logger.debug("Could not load behavioral anomalies: %s", e)

        return RiskScoringContext(
            application=app,
            vulnerabilities=list(vuln_map.values()),
            endpoints_by_id=ep_by_id,
            relationships=relationships,
            workflows=workflows,
            attack_chains=attack_chains,
            anomalies=anomalies,
        )
