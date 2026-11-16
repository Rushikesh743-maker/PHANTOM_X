import uuid
from typing import Any, Dict, List, Optional
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import SafetyClassification
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    ExpectedAccessDecision,
)

ADMIN_PATH_INDICATORS = (
    "admin",
    "manage",
    "config",
    "settings",
    "roles",
    "permissions",
    "grant",
    "revoke",
    "purge",
    "system",
    "internal",
    "audit",
)


class BflaMatrixScenarioGenerator:
    """
    Generates Broken Function Level Authorization (BFLA / Vertical Privilege Escalation) scenarios.
    Tests administrative and elevated functions using lower-privileged synthetic roles.
    """

    @classmethod
    def generate(
        cls,
        endpoint: DiscoveredEndpoint,
        role_mappings: Optional[List[Any]] = None,
    ) -> List[AuthScenarioDefinition]:
        scenarios: List[AuthScenarioDefinition] = []
        m_str = (
            endpoint.method.value
            if hasattr(endpoint.method, "value")
            else str(endpoint.method).upper()
        )
        norm_path = endpoint.normalized_path or endpoint.path
        norm_path_lower = norm_path.lower()

        # Check path indicators
        has_admin_indicator = any(kw in norm_path_lower for kw in ADMIN_PATH_INDICATORS)

        # Check role mapping context from Feature 6
        has_role_mapping = False
        if role_mappings:
            ep_id_str = str(endpoint.id)
            for rm in role_mappings:
                if getattr(rm, "object_id", None) == ep_id_str:
                    has_role_mapping = True
                    break

        if not (has_admin_indicator or has_role_mapping):
            return scenarios

        safety = (
            SafetyClassification.SAFE_READ_ONLY
            if m_str in ("GET", "HEAD", "OPTIONS")
            else SafetyClassification.STATE_MODIFYING
        )

        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-bfla-role-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.BFLA_ELEVATION,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="BFLA",
                name=f"BFLA Role Privilege Elevation Check on {m_str} {norm_path}",
                description=(
                    f"Tests whether low-privileged synthetic identity can invoke elevated function {m_str} {norm_path}."
                ),
                identity_requirements={
                    "required_role": "ADMIN",
                    "attacker_role": "MEMBER",
                    "uses_synthetic": True,
                },
                token_variant="LOW_PRIVILEGE_SYNTHETIC_BEARER",
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=403,
                is_environment_safe=True,
                safety_classification=safety,
                rationale=(
                    f"Administrative function {m_str} {norm_path} must strictly enforce role-based access control. "
                    "Invocations by lower-privileged roles must be rejected with HTTP 403 Forbidden."
                ),
                parameters={
                    "target_privilege_level": "ADMINISTRATIVE",
                    "attacker_role": "MEMBER",
                },
            )
        )

        return scenarios
