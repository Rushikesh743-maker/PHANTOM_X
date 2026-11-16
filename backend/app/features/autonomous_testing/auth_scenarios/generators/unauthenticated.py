import uuid
from typing import List, Optional
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import SafetyClassification
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    ExpectedAccessDecision,
)


class UnauthenticatedScenarioGenerator:
    """
    Generates unauthenticated and empty-credential scenarios.
    Evaluates whether endpoints intended to be protected properly enforce mandatory authentication.
    """

    @classmethod
    def generate(cls, endpoint: DiscoveredEndpoint) -> List[AuthScenarioDefinition]:
        scenarios: List[AuthScenarioDefinition] = []
        m_str = (
            endpoint.method.value
            if hasattr(endpoint.method, "value")
            else str(endpoint.method).upper()
        )
        norm_path = endpoint.normalized_path or endpoint.path
        raw_meta = endpoint.raw_metadata if isinstance(endpoint.raw_metadata, dict) else {}

        auth_unknown = (
            raw_meta.get("auth_determined") is False
            or raw_meta.get("auth_state") == "UNKNOWN"
        )
        is_explicitly_public = (endpoint.auth_required is False) and not auth_unknown

        if is_explicitly_public:
            # Endpoint is explicitly declared public in spec.
            # Record an informational public consistency check
            scenarios.append(
                AuthScenarioDefinition(
                    scenario_id=f"scn-unauth-pub-{uuid.uuid4().hex[:8]}",
                    archetype=AuthScenarioArchetype.UNAUTHENTICATED,
                    endpoint_id=endpoint.id,
                    endpoint_path=norm_path,
                    http_method=m_str,
                    test_category="PUBLIC_ENDPOINT_INTEGRITY",
                    name=f"Public Access Verification on {m_str} {norm_path}",
                    description=f"Confirms that intentionally public endpoint {m_str} {norm_path} operates without auth.",
                    identity_requirements={"synthetic_identity": "UNAUTHENTICATED"},
                    token_variant="NONE",
                    expected_decision=ExpectedAccessDecision.PUBLIC,
                    expected_status_hint=200,
                    is_environment_safe=True,
                    safety_classification=SafetyClassification.SAFE_READ_ONLY,
                    rationale="Endpoint is declared public in API documentation; expected access decision is PUBLIC.",
                    parameters={"auth_header": None},
                )
            )
            return scenarios

        # Endpoint is protected or auth state is unknown
        if auth_unknown:
            expected_dec = ExpectedAccessDecision.UNKNOWN_REQUIRES_EVIDENCE
            expected_hint = None
            rationale_text = (
                "Authentication requirement could not be definitively determined from API specification. "
                "Empirical probe required to establish baseline authentication enforcement."
            )
        else:
            expected_dec = ExpectedAccessDecision.DENIED
            expected_hint = 401
            rationale_text = (
                f"Endpoint {m_str} {norm_path} specifies mandatory authentication. "
                "Requests lacking credentials must be rejected."
            )

        # 1. Missing Authorization Header
        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-unauth-none-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.UNAUTHENTICATED,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BROKEN_AUTH",
                name=f"Missing Authorization Header on {m_str} {norm_path}",
                description=f"Tests whether requests completely omitting authentication headers are denied.",
                identity_requirements={"synthetic_identity": "UNAUTHENTICATED"},
                token_variant="NONE",
                expected_decision=expected_dec,
                expected_status_hint=expected_hint,
                is_environment_safe=True,
                safety_classification=SafetyClassification.SAFE_READ_ONLY,
                rationale=rationale_text,
                parameters={"headers_omitted": ["Authorization", "Cookie", "X-API-Key"]},
            )
        )

        # 2. Empty Bearer Header
        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-unauth-empty-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.UNAUTHENTICATED,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BROKEN_AUTH",
                name=f"Empty Bearer Token on {m_str} {norm_path}",
                description="Tests whether an empty 'Bearer ' header is rejected without falling back to public handling.",
                identity_requirements={"synthetic_identity": "EMPTY_TOKEN"},
                token_variant="EMPTY_BEARER",
                expected_decision=expected_dec,
                expected_status_hint=expected_hint,
                is_environment_safe=True,
                safety_classification=SafetyClassification.SAFE_READ_ONLY,
                rationale="Empty authentication credentials must be treated as unauthenticated.",
                parameters={"headers": {"Authorization": "Bearer "}},
            )
        )

        return scenarios
