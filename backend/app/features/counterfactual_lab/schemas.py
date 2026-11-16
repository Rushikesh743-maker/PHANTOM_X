import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from shared.enums.common import SafetyClassification


class ExperimentStage(str, Enum):
    BASELINE = "BASELINE"
    CONTROL = "CONTROL"
    ATTACK = "ATTACK"


class ExperimentStageResult(BaseModel):
    stage: ExperimentStage
    status_code: Optional[int] = None
    elapsed_ms: Optional[float] = None
    skipped: bool = False
    skip_reason: Optional[str] = None
    body_snippet: Optional[str] = None


class ExperimentRunRequest(BaseModel):
    override_headers: Optional[Dict[str, str]] = None
    dry_run: bool = False
    stateful_rollback_confirmed: bool = False


class ExperimentDefineRequest(BaseModel):
    test_id: uuid.UUID
    scenario_parameters: Optional[Dict[str, Any]] = None


class CounterfactualExperimentResponse(BaseModel):
    test_id: uuid.UUID
    plan_id: uuid.UUID
    application_id: uuid.UUID
    endpoint_id: uuid.UUID
    endpoint_path: str
    http_method: str
    test_category: str
    access_decision: str  # ACCESS_GRANTED, DENIED, PUBLIC, BODY_DIFFERS, BLOCKED, INCONCLUSIVE
    invariant_violated: bool
    differential_summary: Dict[str, Any] = Field(default_factory=dict)
    stages: List[ExperimentStageResult] = Field(default_factory=list)
    evidence_id: Optional[uuid.UUID] = None
    vulnerability_id: Optional[uuid.UUID] = None
    verification_outcome: Optional[str] = None
    executed_at: datetime
    is_verified: bool = False
    detail: str = ""
