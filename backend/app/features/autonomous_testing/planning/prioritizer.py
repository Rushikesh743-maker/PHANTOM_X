import re
from typing import Any, Dict, List, Optional, Set, Tuple
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import EndpointRiskLevel
from app.features.autonomous_testing.planning.schemas import PlanningPriorityBand

SENSITIVE_KEYWORDS = (
    "auth",
    "admin",
    "token",
    "secret",
    "key",
    "password",
    "credential",
    "payment",
    "user",
    "role",
    "session",
    "permission",
    "account",
    "invoice",
    "order",
    "tenant",
)


class PlanPrioritizer:
    """
    Computes deterministic, explainable priority rankings (0-100) for security test scenarios.
    Combines static endpoint prominence with structural lineage and hypothesis evidence.
    """

    @classmethod
    def calculate_priority(
        cls,
        endpoint: DiscoveredEndpoint,
        hypothesis_category: str,
        has_lineage_dependency: bool = False,
        has_behavioral_anomaly: bool = False,
        has_role_discrepancy: bool = False,
        is_workflow_step: bool = False,
    ) -> Tuple[float, PlanningPriorityBand, List[str], str]:
        m_str = (
            endpoint.method.value
            if hasattr(endpoint.method, "value")
            else str(endpoint.method).upper()
        )
        r_str = (
            endpoint.risk_level.value
            if hasattr(endpoint.risk_level, "value")
            else str(endpoint.risk_level).upper()
        )
        norm_path = endpoint.normalized_path.lower()
        raw_meta = endpoint.raw_metadata if isinstance(endpoint.raw_metadata, dict) else {}

        score = 0.0
        signals: List[str] = []
        reasons: List[str] = []

        # Signal 1: State-Modifying HTTP Method (+25)
        if m_str in ("POST", "PUT", "DELETE", "PATCH"):
            score += 25.0
            signals.append("STATE_MODIFYING_METHOD")
            reasons.append(f"HTTP method '{m_str}' modifies persistent state (+25)")

        # Signal 2: Path Parameters / Object Identifiers (+25)
        has_path_param = bool(re.search(r"\{[a-zA-Z0-9_\-]+\}", norm_path))
        if has_path_param:
            score += 25.0
            signals.append("OBJECT_IDENTIFIER_PARAMETER")
            reasons.append("Path contains object identifier parameter (+25)")

        # Signal 3: Authentication Context (+15 to +20)
        auth_unknown = (
            raw_meta.get("auth_determined") is False
            or raw_meta.get("auth_state") == "UNKNOWN"
        )
        if not auth_unknown:
            if endpoint.auth_required and has_path_param:
                score += 15.0
                signals.append("AUTHENTICATED_RESOURCE_BOUNDARY")
                reasons.append("Authenticated endpoint accessing specific object identifier (+15)")
            elif not endpoint.auth_required and m_str in ("POST", "PUT", "DELETE", "PATCH"):
                score += 20.0
                signals.append("UNAUTHENTICATED_MUTATION")
                reasons.append("Unauthenticated state modification boundary (+20)")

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
        matched_kw = [kw for kw in SENSITIVE_KEYWORDS if kw in norm_path]
        if matched_kw:
            score += 15.0
            signals.append("SENSITIVE_RESOURCE_INDICATOR")
            reasons.append(f"Path matches sensitive resource keywords ({', '.join(matched_kw[:3])}) (+15)")

        # Signal 6: Testability Readiness (+10)
        conf = float(endpoint.confidence_score) if endpoint.confidence_score is not None else 1.0
        if conf >= 0.8 and (endpoint.request_schema or endpoint.response_schema):
            score += 10.0
            signals.append("HIGH_TESTABILITY_READINESS")
            reasons.append("High discovery confidence and available schema definitions (+10)")

        # Signal 7: Inter-Endpoint Lineage Context (+10)
        if has_lineage_dependency:
            score += 10.0
            signals.append("LINEAGE_DEPENDENCY_PRODUCER_CONSUMER")
            reasons.append("Endpoint linked to verified parameter lineage (+10)")

        # Signal 8: Behavioral Anomaly or Role Discrepancy Evidence (+10)
        if has_behavioral_anomaly or has_role_discrepancy:
            score += 10.0
            signals.append("DISCREPANCY_OR_ANOMALY_EVIDENCE")
            reasons.append("Supported by behavioral anomaly or role permission discrepancy evidence (+10)")

        # Signal 9: Multi-Step Workflow Context (+5)
        if is_workflow_step:
            score += 5.0
            signals.append("WORKFLOW_SEQUENCE_MEMBER")
            reasons.append("Endpoint participates in a multi-step business workflow (+5)")

        # Clamp between 0.0 and 100.0
        clamped_score = min(100.0, max(0.0, score))

        if clamped_score >= 75.0:
            band = PlanningPriorityBand.CRITICAL
        elif clamped_score >= 50.0:
            band = PlanningPriorityBand.HIGH
        elif clamped_score >= 25.0:
            band = PlanningPriorityBand.MEDIUM
        else:
            band = PlanningPriorityBand.LOW

        explanation = (
            f"Priority score {clamped_score:.1f} ({band.value}): "
            + "; ".join(reasons)
            + f". Target category '{hypothesis_category}'."
        )

        return clamped_score, band, signals, explanation
