import uuid
import re
from typing import List, Dict, Any, Optional, Set, Union, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, desc

from app.models.user import User
from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from shared.enums.common import HttpMethod, EndpointRiskLevel

# Optional integrations with Feature 4 and Feature 5 if available
try:
    from app.features.application_intelligence.behavioral_digital_twin.models import (
        BehavioralTransition,
    )
except ImportError:
    BehavioralTransition = None

try:
    from app.features.application_intelligence.workflow_discovery.models import (
        DiscoveredWorkflow,
    )
except ImportError:
    DiscoveredWorkflow = None

from app.features.application_intelligence.api_inventory_mapping.schemas import (
    RelationshipClassification,
    RelationshipType,
    LineageMatchedParameter,
    LineageEdge,
    EndpointLineageProfile,
    TopologyNode,
    ResourceClusterNode,
    TopologyEdge,
    TopologyGraphResponse,
    GapType,
    CoverageGapFinding,
    CoverageGapsReport,
    TestingPriorityCategory,
    TestingPriorityCandidate,
    TestingPriorityReport,
)
from app.features.application_intelligence.api_inventory_mapping.lineage_engine import LineageEngine


class ApiInventoryMappingService:
    """
    Core domain service coordinating API Inventory clustering, evidence-based topology mapping,
    lineage resolution, coverage gap analysis, and deterministic testing prioritization.
    """

    def __init__(
        self,
        db: Optional[AsyncSession] = None,
        organization_id: Optional[uuid.UUID] = None,
        current_user: Optional[User] = None,
    ):
        self.db = db
        if current_user and hasattr(current_user, "organization_id"):
            self.organization_id = current_user.organization_id
        else:
            self.organization_id = organization_id

    @classmethod
    def _resolve_context(
        cls,
        instance: Optional["ApiInventoryMappingService"],
        db: Optional[AsyncSession],
        organization_id: Optional[uuid.UUID],
        current_user: Optional[User],
    ) -> Tuple[AsyncSession, uuid.UUID]:
        """Resolves active AsyncSession and organization_id from call arguments or instance state."""
        resolved_db = db or (instance.db if instance else None)
        if not resolved_db:
            raise ValueError("AsyncSession (db) must be provided to ApiInventoryMappingService.")

        resolved_org = None
        if current_user and hasattr(current_user, "organization_id"):
            resolved_org = current_user.organization_id
        elif organization_id:
            resolved_org = organization_id
        elif instance and instance.organization_id:
            resolved_org = instance.organization_id

        if not resolved_org:
            raise ValueError("organization_id or current_user must be provided for multi-tenant isolation.")

        return resolved_db, resolved_org

    @classmethod
    async def _verify_application_ownership(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        organization_id: uuid.UUID,
    ) -> Application:
        """Enforces multi-tenant ownership for application resources."""
        stmt = select(Application).where(
            and_(
                Application.id == application_id,
                Application.organization_id == organization_id,
            )
        )
        res = await db.execute(stmt)
        app = res.scalar_one_or_none()
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application {application_id} not found or access denied.",
            )
        return app

    @classmethod
    async def _verify_environment_ownership(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        environment_id: uuid.UUID,
    ) -> ApplicationEnvironment:
        """Validates that the requested environment belongs to the specified application."""
        stmt = select(ApplicationEnvironment).where(
            and_(
                ApplicationEnvironment.id == environment_id,
                ApplicationEnvironment.application_id == application_id,
            )
        )
        res = await db.execute(stmt)
        env = res.scalar_one_or_none()
        if not env:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Environment {environment_id} not found for application {application_id}.",
            )
        return env

    @classmethod
    def _extract_parameters_summary(cls, parameters: List[Any]) -> Dict[str, int]:
        """Summarizes parameter counts by location without returning heavy schema representations."""
        summary = {"path": 0, "query": 0, "header": 0, "cookie": 0, "body": 0}
        if isinstance(parameters, list):
            for p in parameters:
                loc = "query"
                if isinstance(p, dict):
                    loc = p.get("in", p.get("location", "query"))
                elif hasattr(p, "location"):
                    loc = getattr(p, "location", "query")
                loc = str(loc).lower()
                if loc in summary:
                    summary[loc] += 1
                else:
                    summary[loc] = 1
        return summary

    async def build_topology_graph(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        cluster_by: str = "resource",
        db: Optional[AsyncSession] = None,
        organization_id: Optional[uuid.UUID] = None,
        current_user: Optional[User] = None,
    ) -> TopologyGraphResponse:
        """
        Builds an evidence-backed API topology graph containing stable endpoint nodes,
        containment clusters, and parameter/behavioral lineage edges.
        """
        resolved_db, resolved_org = self._resolve_context(self, db, organization_id, current_user)
        await self._verify_application_ownership(resolved_db, application_id, resolved_org)

        if environment_id:
            await self._verify_environment_ownership(resolved_db, application_id, environment_id)

        # 1. Query Endpoints
        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == resolved_org,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters)).order_by(
            DiscoveredEndpoint.normalized_path, DiscoveredEndpoint.method
        )
        endpoints = list((await resolved_db.execute(ep_stmt)).scalars().all())

        if not endpoints:
            return TopologyGraphResponse(
                application_id=application_id,
                environment_id=environment_id,
                cluster_by=cluster_by,
                nodes=[],
                edges=[],
                clusters=[],
                total_endpoints=0,
                total_edges=0,
                stats={"methods": {}, "risk_tiers": {}, "orphan_count": 0},
            )

        # 2. Query Resource Relationships
        rel_stmt = select(ResourceRelationship).where(
            ResourceRelationship.application_id == application_id
        )
        relationships = list((await resolved_db.execute(rel_stmt)).scalars().all())

        # 3. Query Behavioral Transitions if Feature 4 model is available
        behavioral_transitions = []
        if BehavioralTransition is not None:
            try:
                bt_stmt = select(BehavioralTransition).where(
                    and_(
                        BehavioralTransition.application_id == application_id,
                        BehavioralTransition.organization_id == resolved_org,
                    )
                )
                behavioral_transitions = list((await resolved_db.execute(bt_stmt)).scalars().all())
            except Exception:
                behavioral_transitions = []

        # 4. Query Discovered Workflows if Feature 5 model is available
        workflows = []
        if DiscoveredWorkflow is not None:
            try:
                wf_stmt = select(DiscoveredWorkflow).where(
                    and_(
                        DiscoveredWorkflow.application_id == application_id,
                        DiscoveredWorkflow.organization_id == resolved_org,
                    )
                )
                workflows = list((await resolved_db.execute(wf_stmt)).scalars().all())
            except Exception:
                workflows = []

        # 5. Build Complete Evidence-Backed Lineage
        lineage_edges = LineageEngine.build_complete_lineage(
            endpoints,
            behavioral_transitions=behavioral_transitions,
            workflows=workflows,
        )

        # 6. Build Endpoint Nodes
        nodes: List[TopologyNode] = []
        node_id_map: Dict[uuid.UUID, TopologyNode] = {}
        connected_endpoint_ids: Set[uuid.UUID] = set()

        for l_edge in lineage_edges:
            connected_endpoint_ids.add(l_edge.source_endpoint_id)
            connected_endpoint_ids.add(l_edge.target_endpoint_id)

        cluster_group_map: Dict[str, List[TopologyNode]] = {}

        method_counts: Dict[str, int] = {}
        risk_counts: Dict[str, int] = {}

        for ep in endpoints:
            m_str = ep.method.value if hasattr(ep.method, "value") else str(ep.method)
            r_str = ep.risk_level.value if hasattr(ep.risk_level, "value") else str(ep.risk_level)

            method_counts[m_str] = method_counts.get(m_str, 0) + 1
            risk_counts[r_str] = risk_counts.get(r_str, 0) + 1

            res_group = LineageEngine.derive_resource_name(ep.normalized_path)
            raw_meta = ep.raw_metadata if isinstance(ep.raw_metadata, dict) else {}
            tags = raw_meta.get("tags", [])
            if not isinstance(tags, list):
                tags = []

            # Determine cluster key based on cluster_by
            cluster_key = "default"
            if cluster_by == "resource":
                cluster_key = res_group
            elif cluster_by == "tag" and tags:
                cluster_key = str(tags[0])
            elif cluster_by == "path":
                parts = [p for p in ep.normalized_path.strip("/").split("/") if p]
                prefix = "/".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else "root")
                cluster_key = f"/{prefix}"

            cluster_id = f"cluster_{cluster_key}" if cluster_by != "none" else None

            node = TopologyNode(
                id=str(ep.id),
                endpoint_id=ep.id,
                label=f"{m_str} {ep.normalized_path}",
                method=m_str,
                path=ep.path,
                normalized_path=ep.normalized_path,
                resource_group=res_group,
                auth_required=bool(ep.auth_required),
                risk_level=r_str,
                discovery_source=str(ep.discovery_source),
                discovery_status=str(ep.discovery_status),
                confidence_score=float(ep.confidence_score),
                tags=tags,
                cluster_id=cluster_id,
                parameters_summary=self._extract_parameters_summary(ep.parameters),
                has_request_schema=bool(ep.request_schema),
                has_response_schema=bool(ep.response_schema),
                is_orphan=ep.id not in connected_endpoint_ids,
            )
            nodes.append(node)
            node_id_map[ep.id] = node

            if cluster_by != "none":
                if cluster_key not in cluster_group_map:
                    cluster_group_map[cluster_key] = []
                cluster_group_map[cluster_key].append(node)

        # 7. Build Clusters
        clusters: List[ResourceClusterNode] = []
        if cluster_by != "none":
            for c_name, member_nodes in cluster_group_map.items():
                clusters.append(
                    ResourceClusterNode(
                        id=f"cluster_{c_name}",
                        name=c_name,
                        cluster_type=cluster_by,
                        endpoint_count=len(member_nodes),
                        endpoint_ids=[n.id for n in member_nodes],
                    )
                )

        # 8. Build Topology Edges
        topology_edges: List[TopologyEdge] = []
        seen_topo_edges: Set[Tuple[str, str]] = set()

        # Add Lineage Edges
        for l_edge in lineage_edges:
            src_str = str(l_edge.source_endpoint_id)
            tgt_str = str(l_edge.target_endpoint_id)
            if (src_str, tgt_str) not in seen_topo_edges:
                seen_topo_edges.add((src_str, tgt_str))
                label_txt = None
                if l_edge.matched_parameters:
                    first_match = l_edge.matched_parameters[0]
                    label_txt = f"{first_match.source_property} -> {first_match.target_parameter}"
                elif l_edge.classification == RelationshipClassification.OBSERVED:
                    label_txt = "observed sequence"

                topology_edges.append(
                    TopologyEdge(
                        id=f"edge_{src_str}_{tgt_str}",
                        source=src_str,
                        target=tgt_str,
                        relationship_type=l_edge.relationship_type,
                        classification=l_edge.classification,
                        label=label_txt,
                        matched_parameters=l_edge.matched_parameters,
                        metadata=l_edge.evidence,
                    )
                )

        # Add Resource Containment Edges
        for rel in relationships:
            src_res = rel.source_resource.lower()
            tgt_res = rel.target_resource.lower()
            c_src = f"cluster_{src_res}"
            c_tgt = f"cluster_{tgt_res}"
            if cluster_by == "resource" and c_src in [c.id for c in clusters] and c_tgt in [c.id for c in clusters]:
                if (c_src, c_tgt) not in seen_topo_edges and c_src != c_tgt:
                    seen_topo_edges.add((c_src, c_tgt))
                    topology_edges.append(
                        TopologyEdge(
                            id=f"edge_{c_src}_{c_tgt}",
                            source=c_src,
                            target=c_tgt,
                            relationship_type=RelationshipType.CONTAINS.value,
                            classification=RelationshipClassification.DECLARED,
                            label="contains",
                            matched_parameters=[],
                            metadata={"is_bidirectional": rel.is_bidirectional},
                        )
                    )

        orphan_count = sum(1 for n in nodes if n.is_orphan)

        return TopologyGraphResponse(
            application_id=application_id,
            environment_id=environment_id,
            cluster_by=cluster_by,
            nodes=nodes,
            edges=topology_edges,
            clusters=clusters,
            total_endpoints=len(nodes),
            total_edges=len(topology_edges),
            stats={
                "methods": method_counts,
                "risk_tiers": risk_counts,
                "orphan_count": orphan_count,
            },
        )

    async def get_endpoint_lineage(
        self,
        application_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        db: Optional[AsyncSession] = None,
        organization_id: Optional[uuid.UUID] = None,
        current_user: Optional[User] = None,
    ) -> EndpointLineageProfile:
        """
        Retrieves the complete incoming and outgoing lineage dependency profile for a specific endpoint.
        """
        resolved_db, resolved_org = self._resolve_context(self, db, organization_id, current_user)
        await self._verify_application_ownership(resolved_db, application_id, resolved_org)

        if environment_id:
            await self._verify_environment_ownership(resolved_db, application_id, environment_id)

        # Fetch candidate endpoints for the application
        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == resolved_org,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters))
        endpoints = list((await resolved_db.execute(ep_stmt)).scalars().all())

        target_ep = next((e for e in endpoints if e.id == endpoint_id), None)
        if not target_ep:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Endpoint {endpoint_id} not found in application {application_id}.",
            )

        # Query behavioral transitions if available
        behavioral_transitions = []
        if BehavioralTransition is not None:
            try:
                bt_stmt = select(BehavioralTransition).where(
                    and_(
                        BehavioralTransition.application_id == application_id,
                        BehavioralTransition.organization_id == resolved_org,
                    )
                )
                behavioral_transitions = list((await resolved_db.execute(bt_stmt)).scalars().all())
            except Exception:
                behavioral_transitions = []

        # Query workflows if available
        workflows = []
        if DiscoveredWorkflow is not None:
            try:
                wf_stmt = select(DiscoveredWorkflow).where(
                    and_(
                        DiscoveredWorkflow.application_id == application_id,
                        DiscoveredWorkflow.organization_id == resolved_org,
                    )
                )
                workflows = list((await resolved_db.execute(wf_stmt)).scalars().all())
            except Exception:
                workflows = []

        all_lineages = LineageEngine.build_complete_lineage(
            endpoints,
            behavioral_transitions=behavioral_transitions,
            workflows=workflows,
        )

        incoming = [edge for edge in all_lineages if edge.target_endpoint_id == endpoint_id]
        outgoing = [edge for edge in all_lineages if edge.source_endpoint_id == endpoint_id]

        return EndpointLineageProfile(
            endpoint_id=endpoint_id,
            incoming=incoming,
            outgoing=outgoing,
            is_orphan=len(incoming) == 0 and len(outgoing) == 0,
            total_incoming=len(incoming),
            total_outgoing=len(outgoing),
        )

    async def detect_coverage_gaps(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        db: Optional[AsyncSession] = None,
        organization_id: Optional[uuid.UUID] = None,
        current_user: Optional[User] = None,
    ) -> CoverageGapsReport:
        """
        Analyzes the application's discovered endpoints for inventory completeness and coverage gaps:
        - Orphan endpoints with no known incoming or outgoing relationships.
        - Missing request schemas on state-modifying endpoints.
        - Missing response schemas.
        - Unassessed risk levels.
        - Low discovery confidence (<0.7).
        - Unknown authentication state.
        - Potentially unauthenticated state-modifying endpoints (only when explicitly known).
        """
        resolved_db, resolved_org = self._resolve_context(self, db, organization_id, current_user)
        await self._verify_application_ownership(resolved_db, application_id, resolved_org)

        if environment_id:
            await self._verify_environment_ownership(resolved_db, application_id, environment_id)

        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == resolved_org,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters))
        endpoints = list((await resolved_db.execute(ep_stmt)).scalars().all())

        if not endpoints:
            return CoverageGapsReport(
                application_id=application_id,
                environment_id=environment_id,
                total_endpoints_analyzed=0,
                gap_count_by_type={},
                findings=[],
            )

        # Build lineage to identify true orphans
        behavioral_transitions = []
        if BehavioralTransition is not None:
            try:
                bt_stmt = select(BehavioralTransition).where(
                    and_(
                        BehavioralTransition.application_id == application_id,
                        BehavioralTransition.organization_id == resolved_org,
                    )
                )
                behavioral_transitions = list((await resolved_db.execute(bt_stmt)).scalars().all())
            except Exception:
                behavioral_transitions = []

        workflows = []
        if DiscoveredWorkflow is not None:
            try:
                wf_stmt = select(DiscoveredWorkflow).where(
                    and_(
                        DiscoveredWorkflow.application_id == application_id,
                        DiscoveredWorkflow.organization_id == resolved_org,
                    )
                )
                workflows = list((await resolved_db.execute(wf_stmt)).scalars().all())
            except Exception:
                workflows = []

        all_edges = LineageEngine.build_complete_lineage(
            endpoints,
            behavioral_transitions=behavioral_transitions,
            workflows=workflows,
        )

        connected_ids = set()
        for edge in all_edges:
            connected_ids.add(edge.source_endpoint_id)
            connected_ids.add(edge.target_endpoint_id)

        findings: List[CoverageGapFinding] = []
        counts: Dict[str, int] = {}

        for ep in endpoints:
            m_str = ep.method.value if hasattr(ep.method, "value") else str(ep.method).upper()
            r_str = ep.risk_level.value if hasattr(ep.risk_level, "value") else str(ep.risk_level).upper()
            raw_meta = ep.raw_metadata if isinstance(ep.raw_metadata, dict) else {}

            # 1. Orphan Endpoints
            if ep.id not in connected_ids:
                counts[GapType.ORPHAN_ENDPOINT.value] = counts.get(GapType.ORPHAN_ENDPOINT.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.ORPHAN_ENDPOINT,
                        severity="MEDIUM",
                        title="Orphan Endpoint Detected",
                        description=f"Endpoint {m_str} {ep.normalized_path} has no identified lineage or dependency relationships.",
                        reason="No incoming producers, outgoing consumers, or behavioral sequences were detected. Note: orphan status represents an inventory gap, not a confirmed vulnerability.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Document caller endpoints or capture runtime API traffic to establish lineage connections.",
                    )
                )

            # 2. Missing Request Schemas on State-Modifying Methods
            is_mutation = m_str in ("POST", "PUT", "PATCH")
            if is_mutation and (not ep.request_schema or ep.request_schema == {}):
                counts[GapType.MISSING_REQUEST_SCHEMA.value] = counts.get(GapType.MISSING_REQUEST_SCHEMA.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.MISSING_REQUEST_SCHEMA,
                        severity="MEDIUM",
                        title="Missing Request Schema",
                        description=f"State-modifying endpoint {m_str} {ep.normalized_path} has no documented request payload schema.",
                        reason="Missing request schema prevents automated request synthesis and contract testing.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Provide an OpenAPI requestBody or Postman body schema for this route.",
                    )
                )

            # 3. Missing Response Schemas
            if not ep.response_schema or ep.response_schema == {}:
                counts[GapType.MISSING_RESPONSE_SCHEMA.value] = counts.get(GapType.MISSING_RESPONSE_SCHEMA.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.MISSING_RESPONSE_SCHEMA,
                        severity="LOW",
                        title="Missing Response Schema",
                        description=f"Endpoint {m_str} {ep.normalized_path} has no documented success response schema.",
                        reason="Absence of response schema restricts downstream parameter lineage inference.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Document status 200/201 response schemas in the API specification.",
                    )
                )

            # 4. Unassessed Risk
            if r_str in (EndpointRiskLevel.UNASSESSED.value, "UNASSESSED"):
                counts[GapType.UNASSESSED_RISK.value] = counts.get(GapType.UNASSESSED_RISK.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.UNASSESSED_RISK,
                        severity="INFO",
                        title="Unassessed Endpoint Risk",
                        description=f"Endpoint {m_str} {ep.normalized_path} risk level is UNASSESSED.",
                        reason="Endpoint has not undergone risk tier profiling.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Assign appropriate risk classification based on business sensitivity.",
                    )
                )

            # 5. Low Discovery Confidence
            if float(ep.confidence_score) < 0.70:
                counts[GapType.LOW_CONFIDENCE.value] = counts.get(GapType.LOW_CONFIDENCE.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.LOW_CONFIDENCE,
                        severity="LOW",
                        title="Low Discovery Confidence",
                        description=f"Endpoint {m_str} {ep.normalized_path} confidence score is {ep.confidence_score:.2f} (below 0.70).",
                        reason="Endpoint discovered through heuristic methods with lower certainty.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Corroborate endpoint existence via official specification or confirmed crawl log.",
                    )
                )

            # 6. Unknown Authentication State
            auth_unknown = (
                raw_meta.get("auth_determined") is False
                or raw_meta.get("auth_state") == "UNKNOWN"
                or raw_meta.get("auth_unknown") is True
            )
            if auth_unknown:
                counts[GapType.UNKNOWN_AUTH_STATE.value] = counts.get(GapType.UNKNOWN_AUTH_STATE.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.UNKNOWN_AUTH_STATE,
                        severity="MEDIUM",
                        title="Unknown Authentication State",
                        description=f"Authentication requirement for {m_str} {ep.normalized_path} could not be determined.",
                        reason="Specification lacked explicit security schemes or public access declaration. Unknown auth does not mean unauthenticated.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Explicitly declare security requirements or public scopes in API definitions.",
                    )
                )

            # 7. Explicitly Unauthenticated State-Modifying Endpoints
            # ONLY when auth state is explicitly known to be public (not unknown)
            if is_mutation and (ep.auth_required is False) and not auth_unknown:
                counts[GapType.UNAUTHENTICATED_MUTATION.value] = counts.get(GapType.UNAUTHENTICATED_MUTATION.value, 0) + 1
                findings.append(
                    CoverageGapFinding(
                        endpoint_id=ep.id,
                        gap_type=GapType.UNAUTHENTICATED_MUTATION,
                        severity="HIGH",
                        title="Unauthenticated State-Modifying Route",
                        description=f"State-modifying endpoint {m_str} {ep.normalized_path} has explicitly disabled authentication.",
                        reason="Endpoint modifies application state but is configured without authentication requirements.",
                        endpoint_path=ep.normalized_path,
                        endpoint_method=m_str,
                        remediation_hint="Verify whether public write access is intentional or requires access token protection.",
                    )
                )

        return CoverageGapsReport(
            application_id=application_id,
            environment_id=environment_id,
            total_endpoints_analyzed=len(endpoints),
            gap_count_by_type=counts,
            findings=findings,
        )

    async def calculate_testing_priorities(
        self,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        db: Optional[AsyncSession] = None,
        organization_id: Optional[uuid.UUID] = None,
        current_user: Optional[User] = None,
    ) -> TestingPriorityReport:
        """
        Calculates deterministic, explainable testing priority rankings for endpoints.
        Evaluates static signals (HTTP methods, path parameters, sensitivity keywords, risk levels)
        without labeling endpoints as vulnerable or triggering any active network scans.
        """
        resolved_db, resolved_org = self._resolve_context(self, db, organization_id, current_user)
        await self._verify_application_ownership(resolved_db, application_id, resolved_org)

        if environment_id:
            await self._verify_environment_ownership(resolved_db, application_id, environment_id)

        ep_filters = [
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.organization_id == resolved_org,
        ]
        if environment_id:
            ep_filters.append(DiscoveredEndpoint.environment_id == environment_id)

        ep_stmt = select(DiscoveredEndpoint).where(and_(*ep_filters))
        endpoints = list((await resolved_db.execute(ep_stmt)).scalars().all())

        if not endpoints:
            return TestingPriorityReport(
                application_id=application_id,
                environment_id=environment_id,
                candidates=[],
                total_candidates=0,
            )

        sensitive_keywords = (
            "admin", "auth", "token", "key", "password", "billing",
            "payment", "user", "role", "permission", "credential", "account",
            "secret", "upload", "config", "session"
        )

        candidates: List[TestingPriorityCandidate] = []

        for ep in endpoints:
            m_str = ep.method.value if hasattr(ep.method, "value") else str(ep.method).upper()
            r_str = ep.risk_level.value if hasattr(ep.risk_level, "value") else str(ep.risk_level).upper()
            norm_path = ep.normalized_path.lower()
            raw_meta = ep.raw_metadata if isinstance(ep.raw_metadata, dict) else {}

            score = 0.0
            signals: List[str] = []
            suggested_categories: List[str] = []
            reasons: List[str] = []

            # Signal 1: State-Modifying HTTP Method (+25)
            if m_str in ("POST", "PUT", "DELETE", "PATCH"):
                score += 25.0
                signals.append("STATE_MODIFYING_METHOD")
                reasons.append(f"HTTP method '{m_str}' modifies persistent state (+25)")
                suggested_categories.append("INPUT_VALIDATION_MUTATION")

            # Signal 2: Path Parameters / Object Identifiers (+25)
            has_path_param = bool(re.search(r"\{[a-zA-Z0-9_\-]+\}", norm_path))
            if has_path_param:
                score += 25.0
                signals.append("OBJECT_IDENTIFIER_PARAMETER")
                reasons.append("Path contains object identifier parameter (+25)")
                suggested_categories.append("OBJECT_LEVEL_AUTHORIZATION")

            # Signal 3: Authentication Context (+15 to +20)
            auth_unknown = (
                raw_meta.get("auth_determined") is False
                or raw_meta.get("auth_state") == "UNKNOWN"
            )
            if not auth_unknown:
                if ep.auth_required and has_path_param:
                    score += 15.0
                    signals.append("AUTHENTICATED_RESOURCE_BOUNDARY")
                    reasons.append("Authenticated endpoint accessing specific object identifier (+15)")
                elif not ep.auth_required and m_str in ("POST", "PUT", "DELETE", "PATCH"):
                    score += 20.0
                    signals.append("UNAUTHENTICATED_MUTATION")
                    reasons.append("Unauthenticated state modification boundary (+20)")
                    suggested_categories.append("AUTHENTICATION_BYPASS")

            # Signal 4: Risk Level Profile (+10 to +20)
            if r_str == EndpointRiskLevel.CRITICAL.value or r_str == "CRITICAL":
                score += 20.0
                signals.append("CRITICAL_RISK_TIER")
                reasons.append("Classified under CRITICAL risk tier (+20)")
            elif r_str == EndpointRiskLevel.HIGH.value or r_str == "HIGH":
                score += 15.0
                signals.append("HIGH_RISK_TIER")
                reasons.append("Classified under HIGH risk tier (+15)")
            elif r_str == EndpointRiskLevel.MEDIUM.value or r_str == "MEDIUM":
                score += 10.0
                signals.append("MEDIUM_RISK_TIER")
                reasons.append("Classified under MEDIUM risk tier (+10)")

            # Signal 5: Sensitive Resource Indicator (+15)
            matched_kw = [kw for kw in sensitive_keywords if kw in norm_path]
            if matched_kw:
                score += 15.0
                signals.append("SENSITIVE_RESOURCE_INDICATOR")
                reasons.append(f"Path matches sensitive resource keywords ({', '.join(matched_kw[:3])}) (+15)")
                suggested_categories.append("PRIVILEGE_BOUNDARY_ACCESS")

            # Signal 6: Testability Readiness (+10)
            if float(ep.confidence_score) >= 0.8 and (ep.request_schema or ep.response_schema):
                score += 10.0
                signals.append("HIGH_TESTABILITY_READINESS")
                reasons.append("High discovery confidence and available schema definitions (+10)")

            # Clamp score between 0.0 and 100.0
            clamped_score = min(100.0, max(0.0, score))

            if clamped_score >= 75.0:
                cat = TestingPriorityCategory.CRITICAL
            elif clamped_score >= 50.0:
                cat = TestingPriorityCategory.HIGH
            elif clamped_score >= 25.0:
                cat = TestingPriorityCategory.MEDIUM
            else:
                cat = TestingPriorityCategory.LOW

            explanation = (
                f"Priority score {clamped_score:.1f} ({cat.value}): "
                + "; ".join(reasons)
                + ". Note: this priority ranking reflects static attack-surface prominence and does not declare confirmed vulnerabilities."
            )

            candidates.append(
                TestingPriorityCandidate(
                    endpoint_id=ep.id,
                    path=ep.normalized_path,
                    method=m_str,
                    priority_score=clamped_score,
                    priority_category=cat,
                    contributing_signals=signals,
                    explanation=explanation,
                    suggested_test_categories=list(set(suggested_categories)),
                )
            )

        # Sort candidates descending by priority score
        candidates.sort(key=lambda c: c.priority_score, reverse=True)

        return TestingPriorityReport(
            application_id=application_id,
            environment_id=environment_id,
            candidates=candidates,
            total_candidates=len(candidates),
        )

