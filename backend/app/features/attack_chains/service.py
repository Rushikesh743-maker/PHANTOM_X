import uuid
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, desc

from app.models.user import User
from app.models.application import Application
from app.models.attack_chain import AttackChain
from shared.enums.common import AttackChainSeverity
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

from app.features.attack_chains.schemas import (
    SynthesizeChainsRequest,
    AttackChainDetailResponse,
    ChokePointReport,
    ChokePointItem,
    ChainNode,
    ChainEdge,
)
from app.features.attack_chains.graph_builder import AttackGraphBuilder
from app.features.attack_chains.choke_points import ChokePointAnalyzer
from app.features.attack_chains.provenance import compute_provenance_summary

logger = logging.getLogger("phantom_x.attack_chains.service")


class AttackChainService:
    """
    Attack Chain Intelligence Service.
    Strictly passive analysis correlating vulnerabilities, API lineage, and observed workflows
    into explainable multi-stage exploit graphs with 5-label provenance tracking.
    """

    def __init__(self, db: AsyncSession, current_user: User):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id

    async def _verify_application_access(self, application_id: uuid.UUID) -> Application:
        stmt = select(Application).where(
            and_(
                Application.id == application_id,
                Application.organization_id == self.org_id,
            )
        )
        app = (await self.db.execute(stmt)).scalars().first()
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application {application_id} not found or does not belong to your organization.",
            )
        return app

    async def synthesize_chains(
        self,
        req: SynthesizeChainsRequest,
    ) -> List[AttackChainDetailResponse]:
        app = await self._verify_application_access(req.application_id)

        builder = AttackGraphBuilder(
            db=self.db,
            app_id=req.application_id,
            scan_id=req.scan_id,
        )

        candidates = await builder.build_candidate_chains(max_chains=req.max_chains)
        responses: List[AttackChainDetailResponse] = []

        for c in candidates:
            chain_record = AttackChain(
                application_id=req.application_id,
                scan_id=req.scan_id,
                title=c["title"],
                description=c["description"],
                severity=c["severity"],
                nodes=c["nodes"],
                edges=c["edges"],
                is_verified=c["is_verified"],
            )
            self.db.add(chain_record)
            await self.db.flush()

            # Record audit event
            try:
                recorder = AuditEventRecorder(self.db)
                await recorder.record_event(
                    organization_id=self.org_id,
                    user_id=self.user.id,
                    event_type="ATTACK_CHAIN_SYNTHESIZED",
                    resource_type="AttackChain",
                    resource_id=chain_record.id,
                    action="SYNTHESIZE",
                    status="SUCCESS",
                    details={
                        "title": chain_record.title,
                        "is_verified": chain_record.is_verified,
                        "node_count": len(chain_record.nodes),
                        "edge_count": len(chain_record.edges),
                        "provenance_summary": c.get("provenance_summary", {}),
                    },
                )
            except Exception as e:
                logger.warning("Failed to record audit event for chain synthesis: %s", e)

            node_objs = [ChainNode.model_validate(n) for n in chain_record.nodes]
            edge_objs = [ChainEdge.model_validate(e) for e in chain_record.edges]

            responses.append(
                AttackChainDetailResponse(
                    id=chain_record.id,
                    application_id=chain_record.application_id,
                    scan_id=chain_record.scan_id,
                    title=chain_record.title,
                    description=chain_record.description,
                    severity=chain_record.severity,
                    nodes=node_objs,
                    edges=edge_objs,
                    is_verified=chain_record.is_verified,
                    provenance_summary=c.get("provenance_summary", {}),
                    choke_points=c.get("choke_points", []),
                    created_at=chain_record.created_at or datetime.now(timezone.utc),
                    updated_at=chain_record.updated_at or datetime.now(timezone.utc),
                )
            )

        await self.db.commit()
        return responses

    async def list_chains(
        self,
        application_id: Optional[uuid.UUID] = None,
        scan_id: Optional[uuid.UUID] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[AttackChainDetailResponse]:
        query = (
            select(AttackChain)
            .join(Application, AttackChain.application_id == Application.id)
            .where(Application.organization_id == self.org_id)
        )
        if application_id:
            query = query.where(AttackChain.application_id == application_id)
        if scan_id:
            query = query.where(AttackChain.scan_id == scan_id)

        query = query.order_by(desc(AttackChain.created_at)).limit(limit).offset(offset)
        chains = (await self.db.execute(query)).scalars().all()

        results: List[AttackChainDetailResponse] = []
        for chain in chains:
            node_objs = [ChainNode.model_validate(n) for n in chain.nodes or []]
            edge_objs = [ChainEdge.model_validate(e) for e in chain.edges or []]
            prov_summary = compute_provenance_summary(node_objs, edge_objs)
            choke_items = ChokePointAnalyzer.identify_choke_points(node_objs, edge_objs)
            choke_ids = [cp.node_id for cp in choke_items[:3]]

            results.append(
                AttackChainDetailResponse(
                    id=chain.id,
                    application_id=chain.application_id,
                    scan_id=chain.scan_id,
                    title=chain.title,
                    description=chain.description,
                    severity=chain.severity,
                    nodes=node_objs,
                    edges=edge_objs,
                    is_verified=chain.is_verified,
                    provenance_summary=prov_summary,
                    choke_points=choke_ids,
                    created_at=chain.created_at or datetime.now(timezone.utc),
                    updated_at=chain.updated_at or datetime.now(timezone.utc),
                )
            )
        return results

    async def get_chain(self, chain_id: uuid.UUID) -> AttackChainDetailResponse:
        query = (
            select(AttackChain)
            .join(Application, AttackChain.application_id == Application.id)
            .where(
                and_(
                    AttackChain.id == chain_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        chain = (await self.db.execute(query)).scalars().first()
        if not chain:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attack chain {chain_id} not found or does not belong to your organization.",
            )

        node_objs = [ChainNode.model_validate(n) for n in chain.nodes or []]
        edge_objs = [ChainEdge.model_validate(e) for e in chain.edges or []]
        prov_summary = compute_provenance_summary(node_objs, edge_objs)
        choke_items = ChokePointAnalyzer.identify_choke_points(node_objs, edge_objs)
        choke_ids = [cp.node_id for cp in choke_items[:3]]

        return AttackChainDetailResponse(
            id=chain.id,
            application_id=chain.application_id,
            scan_id=chain.scan_id,
            title=chain.title,
            description=chain.description,
            severity=chain.severity,
            nodes=node_objs,
            edges=edge_objs,
            is_verified=chain.is_verified,
            provenance_summary=prov_summary,
            choke_points=choke_ids,
            created_at=chain.created_at or datetime.now(timezone.utc),
            updated_at=chain.updated_at or datetime.now(timezone.utc),
        )

    async def get_choke_points(self, chain_id: uuid.UUID) -> ChokePointReport:
        chain_detail = await self.get_chain(chain_id)
        node_objs = chain_detail.nodes
        edge_objs = chain_detail.edges

        choke_items = ChokePointAnalyzer.identify_choke_points(node_objs, edge_objs)

        return ChokePointReport(
            chain_id=chain_id,
            application_id=chain_detail.application_id,
            total_choke_points=len(choke_items),
            choke_points=choke_items,
        )
