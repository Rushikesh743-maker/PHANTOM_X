import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, ConfigDict

from shared.enums.common import AttackChainSeverity, VulnerabilitySeverity


class ProvenanceType(str, Enum):
    OBSERVED = "OBSERVED"        # Backed by runtime traffic, workflows, or observed transitions
    VERIFIED = "VERIFIED"        # Empirically validated by ProofEngine/Feature 8 with independent proof
    INFERRED = "INFERRED"        # Derived from API specs, lineage, or resource relationship schemas
    HYPOTHETICAL = "HYPOTHETICAL"  # Plausible hypothesis lacking active execution or schema proof
    DISPUTED = "DISPUTED"        # Contradicted by differential testing or security invariants


class ChainNode(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str = Field(..., description="Unique node identifier in graph, e.g. 'node-1' or vulnerability ID")
    label: str = Field(..., description="Display label for node")
    step_type: str = Field(..., description="e.g. DISCOVERY, AUTH_BYPASS, IDOR_READ, PRIVILEGE_ESCALATION, EXFILTRATION")
    endpoint: Optional[str] = Field(None, description="Path / method string if applicable")
    endpoint_id: Optional[uuid.UUID] = None
    vulnerability_id: Optional[uuid.UUID] = None
    severity: VulnerabilitySeverity = VulnerabilitySeverity.MEDIUM
    provenance: ProvenanceType = ProvenanceType.INFERRED
    evidence_id: Optional[uuid.UUID] = None
    evidence_summary: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ChainEdge(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str = Field(..., description="Unique edge identifier, e.g. 'edge-1-2'")
    source: str = Field(..., description="Source node ID")
    target: str = Field(..., description="Target node ID")
    description: str = Field(..., description="Transition rationale or data handoff mechanism")
    provenance: ProvenanceType = ProvenanceType.INFERRED
    transition_type: Optional[str] = None
    evidence_id: Optional[uuid.UUID] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ChokePointItem(BaseModel):
    node_id: str
    label: str
    step_type: str
    endpoint: Optional[str] = None
    vulnerability_id: Optional[uuid.UUID] = None
    severity: VulnerabilitySeverity = VulnerabilitySeverity.HIGH
    provenance: ProvenanceType = ProvenanceType.INFERRED
    severed_paths_count: int = 1
    impact_score: float = Field(0.0, ge=0.0, le=100.0)
    recommendation: str


class ChokePointReport(BaseModel):
    chain_id: uuid.UUID
    application_id: uuid.UUID
    total_choke_points: int
    choke_points: List[ChokePointItem] = Field(default_factory=list)


class AttackChainDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    application_id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    title: str
    description: str
    severity: AttackChainSeverity
    nodes: List[ChainNode] = Field(default_factory=list)
    edges: List[ChainEdge] = Field(default_factory=list)
    is_verified: bool = False
    provenance_summary: Dict[str, int] = Field(default_factory=dict)
    choke_points: List[str] = Field(default_factory=list, description="IDs of choke-point nodes")
    created_at: datetime
    updated_at: datetime


class SynthesizeChainsRequest(BaseModel):
    application_id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    max_chains: int = Field(10, ge=1, le=50)
