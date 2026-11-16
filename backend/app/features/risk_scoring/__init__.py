"""
Feature 12: Risk Scoring & Prioritization
Centralized, deterministic, multi-dimensional risk engine.
Evaluates discovered vulnerabilities passively across 6 dimensions without executing live attacks.
"""

from app.features.risk_scoring.schemas import (
    RiskLevel,
    RemediationPriority,
    RiskFactorType,
    ContributingFactor,
    DimensionBreakdown,
    AttackChainContext,
    VulnerabilityRiskAssessment,
    RiskDistributionSummary,
    AssessRiskRequest,
    PrioritizedVulnerabilitiesQuery,
    PrioritizedVulnerabilitiesResponse,
)
from app.features.risk_scoring.engine import DeterministicRiskScoringEngine
from app.features.risk_scoring.context_aggregator import RiskContextAggregator, RiskScoringContext
from app.features.risk_scoring.service import RiskScoringService
from app.features.risk_scoring.routes import router as risk_scoring_router

__all__ = [
    "RiskLevel",
    "RemediationPriority",
    "RiskFactorType",
    "ContributingFactor",
    "DimensionBreakdown",
    "AttackChainContext",
    "VulnerabilityRiskAssessment",
    "RiskDistributionSummary",
    "AssessRiskRequest",
    "PrioritizedVulnerabilitiesQuery",
    "PrioritizedVulnerabilitiesResponse",
    "DeterministicRiskScoringEngine",
    "RiskContextAggregator",
    "RiskScoringContext",
    "RiskScoringService",
    "risk_scoring_router",
]
