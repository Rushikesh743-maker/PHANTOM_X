import re
import uuid
from typing import List, Optional
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import SafetyClassification
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    ExpectedAccessDecision,
)


class BolaMatrixScenarioGenerator:
    """
    Generates Broken Object Level Authorization (BOLA / IDOR) matrix scenarios.
    Focuses on endpoints accessing specific object identifiers across synthetic identity pairs.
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

        # Check for path parameter pattern
        path_params = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", norm_path)
        if not path_params:
            return scenarios

        target_param = path_params[0]

        auth_unknown = (
            raw_meta.get("auth_determined") is False
            or raw_meta.get("auth_state") == "UNKNOWN"
        )
        is_explicitly_public = (endpoint.auth_required is False) and not auth_unknown

        if is_explicitly_public:
            return scenarios

        safety = (
            SafetyClassification.SAFE_READ_ONLY
            if m_str in ("GET", "HEAD", "OPTIONS")
            else SafetyClassification.STATE_MODIFYING
        )

        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-bola-id-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.BOLA_IDOR,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BOLA",
                name=f"BOLA Object Ownership Probe on {m_str} {norm_path}",
                description=(
                    f"Tests whether synthetic User B can access or manipulate User A's object via parameter '{target_param}'."
                ),
                identity_requirements={
                    "primary_identity": "SYNTHETIC_OWNER_A",
                    "attacker_identity": "SYNTHETIC_PEER_B",
                    "resource_owner": "SYNTHETIC_OWNER_A",
                },
                token_variant="VALID_PEER_SYNTHETIC_BEARER",
                target_parameter=target_param,
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=403,
                is_environment_safe=True,
                safety_classification=safety,
                rationale=(
                    f"Accessing object referenced by '{target_param}' using an unrelated authenticated user token "
                    "must be rejected with HTTP 403 Forbidden or HTTP 404 Not Found to prevent horizontal privilege escalation."
                ),
                parameters={
                    "identifier_parameter": target_param,
                    "differential_mode": "CROSS_USER_PEER",
                },
            )
        )

        return scenarios
