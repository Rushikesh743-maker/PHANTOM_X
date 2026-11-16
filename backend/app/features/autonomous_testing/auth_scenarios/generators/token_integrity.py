import uuid
from typing import List, Optional
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import SafetyClassification
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    ExpectedAccessDecision,
)


class TokenIntegrityScenarioGenerator:
    """
    Generates token integrity, lifecycle, and format scenarios:
    - Expired synthetic tokens
    - Corrupted / malformed token signatures
    - Unsigned tokens (alg:none algorithm confusion)
    - Garbage strings
    Restricts unsigned/tampered token tests to authorized test/staging environments.
    """

    @classmethod
    def generate(
        cls,
        endpoint: DiscoveredEndpoint,
        environment_type: Optional[str] = None,
    ) -> List[AuthScenarioDefinition]:
        scenarios: List[AuthScenarioDefinition] = []
        m_str = (
            endpoint.method.value
            if hasattr(endpoint.method, "value")
            else str(endpoint.method).upper()
        )
        norm_path = endpoint.normalized_path or endpoint.path
        raw_meta = endpoint.raw_metadata if isinstance(endpoint.raw_metadata, dict) else {}

        # Skip endpoints explicitly declared public
        auth_unknown = (
            raw_meta.get("auth_determined") is False
            or raw_meta.get("auth_state") == "UNKNOWN"
        )
        if (endpoint.auth_required is False) and not auth_unknown:
            return scenarios

        is_prod = (environment_type or "").strip().lower() in ("production", "prod")

        # 1. Deliberately Corrupted Token Signature
        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-token-corrupt-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.TOKEN_INTEGRITY,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BROKEN_AUTH",
                name=f"Corrupted Signature Token on {m_str} {norm_path}",
                description="Tests whether tokens with invalid cryptographic signatures are rejected.",
                identity_requirements={"synthetic_identity": "CORRUPTED_SYNTHETIC_BEARER"},
                token_variant="CORRUPTED_SIGNATURE",
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=401,
                is_environment_safe=True,
                safety_classification=SafetyClassification.SAFE_READ_ONLY,
                rationale="Tokens with tampered or invalid cryptographic signatures must fail verification.",
                parameters={"tamper_type": "APPEND_GARBAGE_TO_SIGNATURE"},
            )
        )

        # 2. Expired Synthetic Token
        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-token-expired-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.TOKEN_INTEGRITY,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BROKEN_AUTH",
                name=f"Expired Token Rejection Check on {m_str} {norm_path}",
                description="Tests whether past-expiration synthetic tokens are rejected.",
                identity_requirements={"synthetic_identity": "EXPIRED_SYNTHETIC_BEARER"},
                token_variant="EXPIRED",
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=401,
                is_environment_safe=True,
                safety_classification=SafetyClassification.SAFE_READ_ONLY,
                rationale="Expired authentication sessions must be denied immediate access.",
                parameters={"tamper_type": "EXPIRED_TIMESTAMP_PAYLOAD"},
            )
        )

        # 3. Unsigned Token / alg: none (Algorithm Confusion)
        # Permitted ONLY in staging/test environments; prohibited in production
        is_safe_for_alg_none = not is_prod
        rationale_alg_none = (
            "Tests whether JWT parser strictly rejects alg=none tokens. "
            "Confined strictly to authorized non-production test environments."
            if is_safe_for_alg_none
            else "PROHIBITED IN PRODUCTION: Algorithm-confusion testing is confined to authorized test environments."
        )

        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-token-algnone-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.TOKEN_INTEGRITY,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BROKEN_AUTH",
                name=f"Algorithm Confusion (alg:none) Check on {m_str} {norm_path}",
                description="Tests whether tokens with 'alg: none' and empty signature are rejected.",
                identity_requirements={"synthetic_identity": "UNSIGNED_SYNTHETIC_JWT"},
                token_variant="UNSIGNED_ALG_NONE",
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=401,
                is_environment_safe=is_safe_for_alg_none,
                safety_classification=SafetyClassification.LOW_RISK_PROBE,
                rationale=rationale_alg_none,
                parameters={"tamper_type": "ALG_NONE_UNSIGNED_HEADER"},
            )
        )

        return scenarios
