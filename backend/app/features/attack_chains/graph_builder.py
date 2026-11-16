import uuid
import logging
from typing import Any, Dict, List, Optional, Set, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, or_

from app.models.application import Application, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
try:
    from app.features.application_intelligence.workflow_discovery.models import DiscoveredWorkflow
except ImportError:
    DiscoveredWorkflow = None
from app.models.vulnerability import Vulnerability, Evidence
from shared.enums.common import (
    AttackChainSeverity,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.features.attack_chains.schemas import (
    ChainNode,
    ChainEdge,
    ProvenanceType,
)
from app.features.attack_chains.provenance import (
    evaluate_composite_verification,
    compute_provenance_summary,
)
from app.features.attack_chains.choke_points import ChokePointAnalyzer

logger = logging.getLogger("phantom_x.attack_chains.graph_builder")


class AttackGraphBuilder:
    """
    Synthesizes multi-stage attack graphs from confirmed vulnerabilities,
    lineage edges, discovered workflows, and endpoint topology.
    Enforces strict 5-label provenance tracking and composite verification.
    """

    def __init__(self, db: AsyncSession, app_id: uuid.UUID, scan_id: Optional[uuid.UUID] = None):
        self.db = db
        self.app_id = app_id
        self.scan_id = scan_id

    async def build_candidate_chains(
        self,
        max_chains: int = 10,
    ) -> List[Dict[str, Any]]:
        # 1. Fetch Vulnerabilities for this application
        vuln_stmt = (
            select(Vulnerability, Evidence)
            .outerjoin(Evidence, Vulnerability.id == Evidence.vulnerability_id)
            .where(Vulnerability.application_id == self.app_id)
        )
        if self.scan_id:
            vuln_stmt = vuln_stmt.where(Vulnerability.scan_id == self.scan_id)

        rows = (await self.db.execute(vuln_stmt)).all()
        vuln_map: Dict[uuid.UUID, Tuple[Vulnerability, Optional[Evidence]]] = {}
        for v, ev in rows:
            if v.id not in vuln_map or ev is not None:
                vuln_map[v.id] = (v, ev)

        # 2. Fetch Endpoints
        ep_stmt = select(DiscoveredEndpoint).where(DiscoveredEndpoint.application_id == self.app_id)
        endpoints = (await self.db.execute(ep_stmt)).scalars().all()
        ep_by_id = {ep.id: ep for ep in endpoints}

        # 3. Fetch Resource Relationships (Lineage)
        rel_stmt = select(ResourceRelationship).where(ResourceRelationship.application_id == self.app_id)
        relationships = (await self.db.execute(rel_stmt)).scalars().all()

        # 4. Fetch Workflows
        workflows = []
        if DiscoveredWorkflow is not None:
            wf_stmt = select(DiscoveredWorkflow).where(DiscoveredWorkflow.application_id == self.app_id)
            workflows = (await self.db.execute(wf_stmt)).scalars().all()

        synthesized_chains: List[Dict[str, Any]] = []

        # Strategy A: Build exploit paths seeded from confirmed/high-severity vulnerabilities
        vulnerabilities = list(vuln_map.values())
        if vulnerabilities:
            for v, ev in vulnerabilities:
                if len(synthesized_chains) >= max_chains:
                    break
                chain = self._build_chain_for_vulnerability(
                    vuln=v,
                    evidence=ev,
                    ep_by_id=ep_by_id,
                    relationships=relationships,
                    workflows=workflows,
                )
                if chain:
                    synthesized_chains.append(chain)

        # Strategy B: If no vulnerabilities yet, or fewer than desired, build hypothetical / inferred chains from topology
        if len(synthesized_chains) < max_chains and relationships:
            topology_chains = self._build_chains_from_topology(
                ep_by_id=ep_by_id,
                relationships=relationships,
                workflows=workflows,
                limit=max_chains - len(synthesized_chains),
            )
            synthesized_chains.extend(topology_chains)

        # Strategy C: If still no chains, create an initial reconnaissance chain if endpoints exist
        if not synthesized_chains and endpoints:
            recon_chain = self._build_reconnaissance_chain(endpoints)
            if recon_chain:
                synthesized_chains.append(recon_chain)

        return synthesized_chains

    def _build_chain_for_vulnerability(
        self,
        vuln: Vulnerability,
        evidence: Optional[Evidence],
        ep_by_id: Dict[uuid.UUID, DiscoveredEndpoint],
        relationships: List[ResourceRelationship],
        workflows: List[DiscoveredWorkflow],
    ) -> Dict[str, Any]:
        target_ep = ep_by_id.get(vuln.endpoint_id) if vuln.endpoint_id else None
        target_ep_path = (
            (target_ep.normalized_path or target_ep.path) if target_ep else "/api/target"
        )
        target_method = (
            target_ep.method.value if target_ep and hasattr(target_ep.method, "value") else "GET"
        )

        nodes: List[ChainNode] = []
        edges: List[ChainEdge] = []

        # Determine Node 1: Entry / Initial Discovery
        n1_id = f"node-{uuid.uuid4().hex[:8]}"
        nodes.append(
            ChainNode(
                id=n1_id,
                label="API Surface Discovery",
                step_type="DISCOVERY",
                endpoint=f"{target_method} {target_ep_path}",
                endpoint_id=target_ep.id if target_ep else None,
                severity=VulnerabilitySeverity.INFO,
                provenance=ProvenanceType.OBSERVED,
                evidence_summary="Endpoint discovered during inventory enumeration.",
            )
        )

        # Node 2: The Core Vulnerability (BOLA / Auth Bypass / Privilege Escalation)
        n2_id = f"node-{uuid.uuid4().hex[:8]}"
        # Never infer VERIFIED merely from the existence of a vulnerability record;
        # requires actual empirical proof data attached to Evidence.
        has_proof = evidence is not None and bool(evidence.proof_data)
        is_verified_vuln = (
            has_proof and (vuln.status in (VulnerabilityStatus.CONFIRMED, "VERIFIED", VulnerabilityStatus.VERIFIED))
        )
        vuln_prov = ProvenanceType.VERIFIED if is_verified_vuln else ProvenanceType.INFERRED
        v_sev = vuln.severity if isinstance(vuln.severity, VulnerabilitySeverity) else VulnerabilitySeverity.HIGH

        v_type = str(vuln.vulnerability_type or "AUTH_BYPASS").upper()
        step_type = "BOLA_READ" if "BOLA" in v_type or "IDOR" in v_type else (
            "PRIVILEGE_ESCALATION" if "BFLA" in v_type or "PRIVILEGE" in v_type else "AUTH_BYPASS"
        )

        ev_summary = (
            evidence.proof_data.get("assertion", "Empirical proof captured")
            if evidence and isinstance(evidence.proof_data, dict)
            else "Security check confirmed anomalous differential access."
        )

        nodes.append(
            ChainNode(
                id=n2_id,
                label=vuln.title or f"{step_type} on {target_ep_path}",
                step_type=step_type,
                endpoint=f"{target_method} {target_ep_path}",
                endpoint_id=target_ep.id if target_ep else None,
                vulnerability_id=vuln.id,
                severity=v_sev,
                provenance=vuln_prov,
                evidence_id=evidence.id if evidence else None,
                evidence_summary=ev_summary,
            )
        )

        # Edge 1 -> 2: Access & Tampering
        e1_id = f"edge-{uuid.uuid4().hex[:8]}"
        edge_prov = ProvenanceType.VERIFIED if is_verified_vuln else ProvenanceType.INFERRED
        edges.append(
            ChainEdge(
                id=e1_id,
                source=n1_id,
                target=n2_id,
                description=f"Craft tampered parameter or differential token to trigger {step_type}",
                provenance=edge_prov,
                transition_type="DIRECT_EXPLOIT",
            )
        )

        # Check for Downstream Lineage / Lateral Movement
        downstream_rel = [
            r for r in relationships if target_ep and r.source_endpoint_id == target_ep.id
        ]

        if downstream_rel:
            rel = downstream_rel[0]
            dst_ep = ep_by_id.get(rel.target_endpoint_id)
            if dst_ep:
                n3_id = f"node-{uuid.uuid4().hex[:8]}"
                dst_path = dst_ep.normalized_path or dst_ep.path
                dst_method = dst_ep.method.value if hasattr(dst_ep.method, "value") else "POST"
                nodes.append(
                    ChainNode(
                        id=n3_id,
                        label=f"Exfiltration & Resource Access via {dst_path}",
                        step_type="EXFILTRATION",
                        endpoint=f"{dst_method} {dst_path}",
                        endpoint_id=dst_ep.id,
                        severity=VulnerabilitySeverity.CRITICAL,
                        provenance=ProvenanceType.INFERRED,
                        evidence_summary=f"Linked via lineage relationship: {rel.relationship_type}.",
                    )
                )

                e2_id = f"edge-{uuid.uuid4().hex[:8]}"
                edges.append(
                    ChainEdge(
                        id=e2_id,
                        source=n2_id,
                        target=n3_id,
                        description=f"Use compromised identifier to pivot to {dst_path}",
                        provenance=ProvenanceType.INFERRED,
                        transition_type="DATA_DEPENDENCY",
                    )
                )
        else:
            # Add Impact Sink node
            n3_id = f"node-{uuid.uuid4().hex[:8]}"
            nodes.append(
                ChainNode(
                    id=n3_id,
                    label="Unauthorized Data Access / Resource Mutation",
                    step_type="EXFILTRATION",
                    endpoint=f"{target_method} {target_ep_path}",
                    endpoint_id=target_ep.id if target_ep else None,
                    severity=VulnerabilitySeverity.HIGH,
                    provenance=vuln_prov,
                    evidence_summary="Impact stage confirming tenant breach or unauthorized data read.",
                )
            )
            e2_id = f"edge-{uuid.uuid4().hex[:8]}"
            edges.append(
                ChainEdge(
                    id=e2_id,
                    source=n2_id,
                    target=n3_id,
                    description="Extract sensitive records or execute unauthorized privileged operation",
                    provenance=vuln_prov,
                    transition_type="IMPACT",
                )
            )

        # Evaluate Composite Verification
        is_verified = evaluate_composite_verification(nodes, edges)
        prov_summary = compute_provenance_summary(nodes, edges)

        # Choke Points
        choke_point_items = ChokePointAnalyzer.identify_choke_points(nodes, edges)
        choke_ids = [cp.node_id for cp in choke_point_items[:3]]

        title = f"Exploit Path: {vuln.title or step_type} on {target_ep_path}"
        desc = (
            f"Multi-stage attack progression exploiting {step_type} on endpoint {target_ep_path} "
            f"leading to unauthorized access or data exfiltration. "
            f"Provenance: {prov_summary}."
        )

        return {
            "title": title,
            "description": desc,
            "severity": AttackChainSeverity.CRITICAL if vuln.severity == VulnerabilitySeverity.CRITICAL else AttackChainSeverity.HIGH,
            "nodes": [n.model_dump() for n in nodes],
            "edges": [e.model_dump() for e in edges],
            "is_verified": is_verified,
            "provenance_summary": prov_summary,
            "choke_points": choke_ids,
        }

    def _build_chains_from_topology(
        self,
        ep_by_id: Dict[uuid.UUID, DiscoveredEndpoint],
        relationships: List[ResourceRelationship],
        workflows: List[DiscoveredWorkflow],
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        chains: List[Dict[str, Any]] = []
        for rel in relationships[:limit]:
            src_ep = ep_by_id.get(rel.source_endpoint_id)
            dst_ep = ep_by_id.get(rel.target_endpoint_id)
            if not src_ep or not dst_ep:
                continue

            src_path = src_ep.normalized_path or src_ep.path
            dst_path = dst_ep.normalized_path or dst_ep.path

            n1_id = f"node-{uuid.uuid4().hex[:8]}"
            n2_id = f"node-{uuid.uuid4().hex[:8]}"

            nodes = [
                ChainNode(
                    id=n1_id,
                    label=f"Entry: {src_path}",
                    step_type="DISCOVERY",
                    endpoint=src_path,
                    endpoint_id=src_ep.id,
                    severity=VulnerabilitySeverity.LOW,
                    provenance=ProvenanceType.OBSERVED,
                ),
                ChainNode(
                    id=n2_id,
                    label=f"Target: {dst_path}",
                    step_type="PRIVILEGE_ESCALATION",
                    endpoint=dst_path,
                    endpoint_id=dst_ep.id,
                    severity=VulnerabilitySeverity.HIGH,
                    provenance=ProvenanceType.INFERRED,
                ),
            ]

            edges = [
                ChainEdge(
                    id=f"edge-{uuid.uuid4().hex[:8]}",
                    source=n1_id,
                    target=n2_id,
                    description=f"Inferred data relationship ({rel.relationship_type})",
                    provenance=ProvenanceType.INFERRED,
                    transition_type="LINEAGE_STEP",
                )
            ]

            is_verified = evaluate_composite_verification(nodes, edges)
            prov_summary = compute_provenance_summary(nodes, edges)
            choke_point_items = ChokePointAnalyzer.identify_choke_points(nodes, edges)

            chains.append({
                "title": f"Inferred Traversal: {src_path} -> {dst_path}",
                "description": f"Hypothetical attack path derived from API lineage relationship ({rel.relationship_type}).",
                "severity": AttackChainSeverity.MEDIUM,
                "nodes": [n.model_dump() for n in nodes],
                "edges": [e.model_dump() for e in edges],
                "is_verified": is_verified,
                "provenance_summary": prov_summary,
                "choke_points": [cp.node_id for cp in choke_point_items[:2]],
            })

        return chains

    def _build_reconnaissance_chain(
        self,
        endpoints: List[DiscoveredEndpoint],
    ) -> Optional[Dict[str, Any]]:
        if not endpoints:
            return None

        ep = endpoints[0]
        ep_path = ep.normalized_path or ep.path
        n1_id = f"node-{uuid.uuid4().hex[:8]}"
        n2_id = f"node-{uuid.uuid4().hex[:8]}"

        nodes = [
            ChainNode(
                id=n1_id,
                label=f"Public Reconnaissance on {ep_path}",
                step_type="DISCOVERY",
                endpoint=ep_path,
                endpoint_id=ep.id,
                severity=VulnerabilitySeverity.INFO,
                provenance=ProvenanceType.OBSERVED,
            ),
            ChainNode(
                id=n2_id,
                label="Hypothetical Auth Bypass Probe",
                step_type="AUTH_BYPASS",
                endpoint=ep_path,
                endpoint_id=ep.id,
                severity=VulnerabilitySeverity.MEDIUM,
                provenance=ProvenanceType.HYPOTHETICAL,
            ),
        ]
        edges = [
            ChainEdge(
                id=f"edge-{uuid.uuid4().hex[:8]}",
                source=n1_id,
                target=n2_id,
                description="Simulate unauthenticated parameter injection",
                provenance=ProvenanceType.HYPOTHETICAL,
            )
        ]

        return {
            "title": f"Reconnaissance Baseline: {ep_path}",
            "description": "Baseline exploratory path mapped from discovered API endpoints.",
            "severity": AttackChainSeverity.LOW,
            "nodes": [n.model_dump() for n in nodes],
            "edges": [e.model_dump() for e in edges],
            "is_verified": evaluate_composite_verification(nodes, edges),
            "provenance_summary": compute_provenance_summary(nodes, edges),
            "choke_points": [n1_id],
        }
