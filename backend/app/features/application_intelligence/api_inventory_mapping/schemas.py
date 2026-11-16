import uuid
from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class RelationshipClassification(str, Enum):
    DECLARED = "DECLARED"
    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class RelationshipType(str, Enum):
    CONTAINS = "CONTAINS"
    PRODUCES_PARAM_FOR = "PRODUCES_PARAM_FOR"
    OBSERVED_TRANSITION = "OBSERVED_TRANSITION"
    WORKFLOW_SEQUENCE = "WORKFLOW_SEQUENCE"
    DECLARED_LINK = "DECLARED_LINK"


class LineageMatchedParameter(BaseModel):
    source_property: str
    target_parameter: str
    location: str = "path"  # "path", "query", "header", "body"
    source_type: Optional[str] = "string"
    target_type: Optional[str] = "string"


class LineageEdge(BaseModel):
    source_endpoint_id: uuid.UUID
    target_endpoint_id: uuid.UUID
    relationship_type: str = RelationshipType.PRODUCES_PARAM_FOR.value
    classification: RelationshipClassification = RelationshipClassification.INFERRED
    matched_parameters: List[LineageMatchedParameter] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    confidence: float = 1.0


class EndpointLineageProfile(BaseModel):
    endpoint_id: uuid.UUID
    incoming: List[LineageEdge] = Field(default_factory=list)
    outgoing: List[LineageEdge] = Field(default_factory=list)
    is_orphan: bool = False
    total_incoming: int = 0
    total_outgoing: int = 0


class TopologyNode(BaseModel):
    id: str  # str(endpoint.id)
    endpoint_id: uuid.UUID
    label: str
    method: str
    path: str
    normalized_path: str
    resource_group: str
    auth_required: bool
    risk_level: str
    discovery_source: str
    discovery_status: str
    confidence_score: float
    tags: List[str] = Field(default_factory=list)
    cluster_id: Optional[str] = None
    parameters_summary: Dict[str, int] = Field(default_factory=dict)
    has_request_schema: bool = False
    has_response_schema: bool = False
    is_orphan: bool = False


class ResourceClusterNode(BaseModel):
    id: str
    name: str
    cluster_type: str = "resource"  # "resource", "path", "tag"
    endpoint_count: int = 0
    endpoint_ids: List[str] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship_type: str
    classification: RelationshipClassification
    label: Optional[str] = None
    matched_parameters: List[LineageMatchedParameter] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TopologyGraphResponse(BaseModel):
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    cluster_by: str = "resource"
    nodes: List[TopologyNode] = Field(default_factory=list)
    edges: List[TopologyEdge] = Field(default_factory=list)
    clusters: List[ResourceClusterNode] = Field(default_factory=list)
    total_endpoints: int = 0
    total_edges: int = 0
    stats: Dict[str, Any] = Field(default_factory=dict)


class GapType(str, Enum):
    ORPHAN_ENDPOINT = "ORPHAN_ENDPOINT"
    MISSING_REQUEST_SCHEMA = "MISSING_REQUEST_SCHEMA"
    MISSING_RESPONSE_SCHEMA = "MISSING_RESPONSE_SCHEMA"
    UNASSESSED_RISK = "UNASSESSED_RISK"
    LOW_CONFIDENCE = "LOW_CONFIDENCE"
    UNKNOWN_AUTH_STATE = "UNKNOWN_AUTH_STATE"
    UNAUTHENTICATED_MUTATION = "UNAUTHENTICATED_MUTATION"


class CoverageGapFinding(BaseModel):
    endpoint_id: uuid.UUID
    gap_type: GapType
    severity: str  # "HIGH", "MEDIUM", "LOW", "INFO"
    title: str
    description: str
    reason: str
    endpoint_path: str
    endpoint_method: str
    remediation_hint: Optional[str] = None


class CoverageGapsReport(BaseModel):
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    total_endpoints_analyzed: int = 0
    gap_count_by_type: Dict[str, int] = Field(default_factory=dict)
    findings: List[CoverageGapFinding] = Field(default_factory=list)


class TestingPriorityCategory(str, Enum):
    __test__ = False
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class TestingPriorityCandidate(BaseModel):
    __test__ = False
    endpoint_id: uuid.UUID
    path: str
    method: str
    priority_score: float
    priority_category: TestingPriorityCategory
    contributing_signals: List[str] = Field(default_factory=list)
    explanation: str
    suggested_test_categories: List[str] = Field(default_factory=list)


class TestingPriorityReport(BaseModel):
    __test__ = False
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    candidates: List[TestingPriorityCandidate] = Field(default_factory=list)
    total_candidates: int = 0

