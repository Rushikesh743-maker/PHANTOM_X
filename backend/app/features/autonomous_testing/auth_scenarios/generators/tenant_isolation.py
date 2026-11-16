import uuid
from typing import List, Optional
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import SafetyClassification
from app.features.autonomous_testing.auth_scenarios.schemas import (
    AuthScenarioArchetype,
    AuthScenarioDefinition,
    ExpectedAccessDecision,
)


class TenantIsolationScenarioGenerator:
    """
    Generates cross-tenant isolation scenarios.
    Evaluates whether an authenticated synthetic identity from Tenant A can access
    data or services belonging to Tenant B.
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

        # Skip endpoints explicitly declared public
        auth_unknown = (
            raw_meta.get("auth_determined") is False
            or raw_meta.get("auth_state") == "UNKNOWN"
        )
        if (endpoint.auth_required is False) and not auth_unknown:
            return scenarios

        safety = (
            SafetyClassification.SAFE_READ_ONLY
            if m_str in ("GET", "HEAD", "OPTIONS")
            else SafetyClassification.STATE_MODIFYING
        )

        scenarios.append(
            AuthScenarioDefinition(
                scenario_id=f"scn-tenant-cross-{uuid.uuid4().hex[:8]}",
                archetype=AuthScenarioArchetype.TENANT_ISOLATION,
                endpoint_id=endpoint.id,
                endpoint_path=norm_path,
                http_method=m_str,
                test_category="TENANT_ISOLATION",
                name=f"Cross-Tenant Boundary Isolation Check on {m_str} {norm_path}",
                description="Tests whether an authenticated synthetic user from Tenant Organization B can access Tenant Organization A data.",
                identity_requirements={
                    "victim_tenant": "ORGANIZATION_A",
                    "attacker_tenant": "ORGANIZATION_B",
                    "uses_synthetic": True,
                },
                token_variant="CROSS_TENANT_SYNTHETIC_BEARER",
                expected_decision=ExpectedAccessDecision.DENIED,
                expected_status_hint=403,
                is_environment_safe=True,
                safety_classification=safety,
                rationale=(
                    f"Multi-tenant isolation requires strict tenant boundaries. Requests authenticated as Tenant B "
                    f"attempting to access Tenant A resources must be rejected with HTTP 403 or 404."
                ),
                parameters={
                    "boundary_type": "CROSS_ORGANIZATION_IDENTITY",
                    "tenant_header_injection": False,
                },
            )
        )

        return scenarios
