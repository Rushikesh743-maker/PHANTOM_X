import uuid
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from shared.enums.common import SafetyClassification


class AuthScenarioArchetype(str, Enum):
    __test__ = False
    UNAUTHENTICATED = "UNAUTHENTICATED"
    TOKEN_INTEGRITY = "TOKEN_INTEGRITY"
    METHOD_CONSISTENCY = "METHOD_CONSISTENCY"
    BOLA_IDOR = "BOLA_IDOR"
    BFLA_ELEVATION = "BFLA_ELEVATION"
    TENANT_ISOLATION = "TENANT_ISOLATION"


class ExpectedAccessDecision(str, Enum):
    __test__ = False
    DENIED = "DENIED"
    PUBLIC = "PUBLIC"
    ACCESS_GRANTED = "ACCESS_GRANTED"
    UNKNOWN_REQUIRES_EVIDENCE = "UNKNOWN_REQUIRES_EVIDENCE"


class AuthScenarioDefinition(BaseModel):
    __test__ = False
    scenario_id: str
    archetype: AuthScenarioArchetype
    endpoint_id: uuid.UUID
    endpoint_path: str
    http_method: str
    test_category: str
    name: str
    description: str
    identity_requirements: Dict[str, Any] = Field(default_factory=dict)
    token_variant: Optional[str] = None
    target_parameter: Optional[str] = None
    expected_decision: ExpectedAccessDecision = ExpectedAccessDecision.DENIED
    expected_status_hint: Optional[int] = None
    is_environment_safe: bool = True
    safety_classification: SafetyClassification = SafetyClassification.SAFE_READ_ONLY
    rationale: str = ""
    parameters: Dict[str, Any] = Field(default_factory=dict)


class AuthScenarioMatrixResponse(BaseModel):
    __test__ = False
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    total_endpoints: int
    total_scenarios: int
    scenarios_by_archetype: Dict[str, int] = Field(default_factory=dict)
    scenarios: List[AuthScenarioDefinition] = Field(default_factory=list)


class AuthScenarioSummaryResponse(BaseModel):
    __test__ = False
    application_id: uuid.UUID
    total_endpoints: int
    total_scenarios: int
    archetype_counts: Dict[str, int] = Field(default_factory=dict)
    decision_counts: Dict[str, int] = Field(default_factory=dict)
    public_endpoints_count: int = 0
    protected_endpoints_count: int = 0
    environment_restricted_scenarios_count: int = 0


class GenerateAuthTestsRequest(BaseModel):
    __test__ = False
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    archetypes: Optional[List[AuthScenarioArchetype]] = None
    max_scenarios: int = Field(50, ge=1, le=200)
