import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, ConfigDict

from shared.enums.common import SafetyClassification


class BusinessLogicCategory(str, Enum):
    BOOKING_RESERVATION = "BOOKING_RESERVATION"
    CANCELLATION_REFUND = "CANCELLATION_REFUND"
    PAYMENT_TRANSACTION = "PAYMENT_TRANSACTION"
    ORDER_LIFECYCLE = "ORDER_LIFECYCLE"
    DUPLICATE_REPLAY = "DUPLICATE_REPLAY"
    INVALID_STATE_TRANSITION = "INVALID_STATE_TRANSITION"
    QUANTITY_PRICE_LIMIT = "QUANTITY_PRICE_LIMIT"
    WORKFLOW_SEQUENCE = "WORKFLOW_SEQUENCE"
    TIME_DEPENDENT_RULE = "TIME_DEPENDENT_RULE"
    OWNERSHIP_ENTITLEMENT = "OWNERSHIP_ENTITLEMENT"


class EvidenceProvenanceType(str, Enum):
    OBSERVED = "OBSERVED"        # Directly supported by runtime traffic, workflows, or telemetry
    INFERRED = "INFERRED"        # Derived from API specifications, lineage, or resource mappings
    HYPOTHETICAL = "HYPOTHETICAL"  # Plausible business invariant requiring empirical validation
    UNKNOWN = "UNKNOWN"          # Insufficient evidence to establish invariant certainty


class ReviewStatus(str, Enum):
    PENDING_REVIEW = "PENDING_REVIEW"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"


class BusinessRuleDefinition(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    rule_id: str
    rule_name: str
    rule_statement: str = Field(..., description="Deterministic business invariant statement")
    invariant_type: str = Field(..., description="e.g. STATE_INVARIANT, NUMERIC_INVARIANT, IDEMPOTENCY_INVARIANT")
    context_source: str = Field(..., description="e.g. OBSERVED_WORKFLOW, LINEAGE_GRAPH, ENDPOINT_SCHEMA")


class ScenarioStep(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    step_index: int = 1
    action: str = Field(..., description="e.g. BASELINE_VALID_REQUEST, VIOLATING_REQUEST, PREREQUISITE_STEP")
    endpoint_path: str
    http_method: str
    endpoint_id: Optional[uuid.UUID] = None
    payload_modifications: Dict[str, Any] = Field(default_factory=dict)
    headers_modifications: Dict[str, Any] = Field(default_factory=dict)
    expected_behavior: str = Field(..., description="Expected system handling (e.g. reject with 400/409)")


class BusinessLogicScenario(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    scenario_id: str
    application_id: uuid.UUID
    workflow_id: Optional[uuid.UUID] = None
    workflow_name: Optional[str] = None
    name: str
    description: str
    category: BusinessLogicCategory
    business_rule: BusinessRuleDefinition
    target_endpoint_id: Optional[uuid.UUID] = None
    target_endpoint_path: str
    target_http_method: str
    positive_baseline_step: ScenarioStep
    negative_test_step: ScenarioStep
    rationale: str
    supporting_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    provenance: EvidenceProvenanceType = EvidenceProvenanceType.INFERRED
    requires_human_review: bool = False
    review_status: ReviewStatus = ReviewStatus.PENDING_REVIEW
    review_notes: Optional[str] = None
    reviewed_by: Optional[uuid.UUID] = None
    safety_classification: SafetyClassification = SafetyClassification.STATE_MODIFYING
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GenerateBusinessLogicScenariosRequest(BaseModel):
    application_id: uuid.UUID
    workflow_id: Optional[uuid.UUID] = None
    categories: Optional[List[BusinessLogicCategory]] = None
    min_confidence: float = Field(0.3, ge=0.0, le=1.0)
    max_scenarios: int = Field(50, ge=1, le=200)


class UpdateScenarioReviewRequest(BaseModel):
    review_status: ReviewStatus
    review_notes: Optional[str] = None


class BusinessLogicScenarioSummaryResponse(BaseModel):
    application_id: uuid.UUID
    total_scenarios: int
    by_category: Dict[str, int] = Field(default_factory=dict)
    by_provenance: Dict[str, int] = Field(default_factory=dict)
    by_review_status: Dict[str, int] = Field(default_factory=dict)
    average_confidence: float = 0.0
    requires_review_count: int = 0
