import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, ConfigDict

from shared.enums.common import VulnerabilitySeverity, VulnerabilityStatus


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"
    UNKNOWN = "UNKNOWN"


class RemediationPriority(str, Enum):
    P0_IMMEDIATE = "P0_IMMEDIATE"   # Urgent remediation (Active exploit / Critical Choke Point)
    P1_HIGH = "P1_HIGH"             # High priority (Sprint backlog / 7-day SLA)
    P2_MEDIUM = "P2_MEDIUM"         # Medium priority (Standard cycle / 30-day SLA)
    P3_LOW = "P3_LOW"               # Low / Informational (Scheduled maintenance)


class RiskFactorType(str, Enum):
    POSITIVE_RISK = "POSITIVE_RISK"  # Elevates risk (e.g. unauthenticated, internet-facing, verified exploit)
    MITIGATING = "MITIGATING"        # Reduces risk (e.g. requires admin role, internal network, high complexity)
    UNCERTAINTY = "UNCERTAINTY"      # Missing or unobserved information (not treated as safe)


class ContributingFactor(BaseModel):
    dimension: str = Field(..., description="SEVERITY, EXPLOITABILITY, BUSINESS_IMPACT, EXPOSURE, CONFIDENCE, ATTACK_CHAIN")
    factor_type: RiskFactorType
    name: str
    description: str
    score_delta: float
    evidence_reference: Optional[str] = None


class DimensionBreakdown(BaseModel):
    severity_score: float = Field(0.0, ge=0.0, le=100.0)
    exploitability_score: float = Field(0.0, ge=0.0, le=100.0)
    business_impact_score: float = Field(0.0, ge=0.0, le=100.0)
    exposure_score: float = Field(0.0, ge=0.0, le=100.0)
    confidence_score: float = Field(0.0, ge=0.0, le=100.0)
    attack_chain_score: float = Field(0.0, ge=0.0, le=100.0)


class AttackChainContext(BaseModel):
    in_attack_chain: bool = False
    chain_id: Optional[str] = None
    chain_title: Optional[str] = None
    is_choke_point: bool = False
    severed_paths_count: int = 0
    chain_provenance: Optional[str] = None


class VulnerabilityRiskAssessment(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    vulnerability_id: uuid.UUID
    application_id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    vulnerability_title: str
    vulnerability_severity: VulnerabilitySeverity
    vulnerability_status: VulnerabilityStatus
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    endpoint_path: str
    http_method: str

    risk_score: float = Field(..., ge=0.0, le=100.0, description="Normalized score 0.0 - 100.0")
    risk_level: RiskLevel
    remediation_priority: RemediationPriority
    dimension_breakdown: DimensionBreakdown

    contributing_factors: List[ContributingFactor] = Field(default_factory=list)
    missing_information_factors: List[str] = Field(default_factory=list)
    attack_chain_context: AttackChainContext = Field(default_factory=AttackChainContext)

    remediation_recommendation: str
    scoring_model_version: str = "1.0.0"
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RiskDistributionSummary(BaseModel):
    application_id: uuid.UUID
    total_assessed: int
    by_risk_level: Dict[str, int] = Field(default_factory=dict)
    by_remediation_priority: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)
    average_risk_score: float = 0.0
    critical_choke_points_count: int = 0
    uncertain_findings_count: int = 0
    model_version: str = "1.0.0"
    last_assessed_at: Optional[datetime] = None


class AssessRiskRequest(BaseModel):
    application_id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    force_refresh: bool = False


class PrioritizedVulnerabilitiesQuery(BaseModel):
    application_id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    risk_level: Optional[RiskLevel] = None
    severity: Optional[VulnerabilitySeverity] = None
    status: Optional[VulnerabilityStatus] = None
    min_score: Optional[float] = None
    max_score: Optional[float] = None
    choke_point_only: bool = False
    sort_by: str = "risk_score"  # risk_score, severity, cvss_score, assessed_at
    sort_order: str = "desc"     # desc, asc
    limit: int = Field(50, ge=1, le=200)
    offset: int = Field(0, ge=0)


class PrioritizedVulnerabilitiesResponse(BaseModel):
    items: List[VulnerabilityRiskAssessment] = Field(default_factory=list)
    total: int = 0
    offset: int = 0
    limit: int = 50

