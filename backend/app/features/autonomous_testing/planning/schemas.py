import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from shared.enums.common import HttpMethod, SafetyClassification, SecurityTestStatus


class PlanningPriorityBand(str, Enum):
    __test__ = False
    CRITICAL = "CRITICAL"  # >= 75
    HIGH = "HIGH"          # >= 50
    MEDIUM = "MEDIUM"      # >= 25
    LOW = "LOW"            # < 25


class PlannedScenario(BaseModel):
    __test__ = False
    scenario_id: str
    endpoint_id: uuid.UUID
    endpoint_path: str
    http_method: str
    test_category: str  # BOLA, BFLA, BROKEN_AUTH, PARAM_TAMPERING, WORKFLOW_VIOLATION, GAP_HOTSPOT
    title: str
    hypothesis: str
    supporting_evidence: List[str] = Field(default_factory=list)
    preconditions: List[str] = Field(default_factory=list)
    expected_behavior: Optional[str] = None
    safety_classification: SafetyClassification = SafetyClassification.SAFE_READ_ONLY
    priority_score: float = 0.0
    priority_band: PlanningPriorityBand = PlanningPriorityBand.MEDIUM
    contributing_signals: List[str] = Field(default_factory=list)
    explanation: str = ""
    scope_validation: Dict[str, Any] = Field(default_factory=dict)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class PlanGenerateRequest(BaseModel):
    __test__ = False
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    scan_id: Optional[uuid.UUID] = None
    max_scenarios: int = Field(50, ge=1, le=200)
    focus_categories: Optional[List[str]] = None
    include_auth_scenarios: bool = True
    min_priority_score: float = Field(0.0, ge=0.0, le=100.0)


class PlanActionRequest(BaseModel):
    notes: Optional[str] = None


class AttackPlanSummaryResponse(BaseModel):
    __test__ = False
    id: uuid.UUID
    application_id: uuid.UUID
    scan_id: uuid.UUID
    status: str  # DRAFT, APPROVED, REJECTED, EXECUTED
    total_scenarios: int
    scenarios_by_category: Dict[str, int] = Field(default_factory=dict)
    scenarios_by_safety: Dict[str, int] = Field(default_factory=dict)
    highest_priority_score: float = 0.0
    created_at: datetime
    approved_at: Optional[datetime] = None
    approved_by: Optional[uuid.UUID] = None
    notes: Optional[str] = None


class AttackPlanDetailResponse(AttackPlanSummaryResponse):
    __test__ = False
    scenarios: List[PlannedScenario] = Field(default_factory=list)
