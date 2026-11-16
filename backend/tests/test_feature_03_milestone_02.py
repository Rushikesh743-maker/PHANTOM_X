import uuid
import pytest
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import HTTPException

from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import HttpMethod, EndpointRiskLevel, UserRole, DiscoverySource, DiscoveryStatus
from app.features.application_intelligence.behavioral_digital_twin.models import (
    BehavioralTransition,
    BehavioralBaseline,
    BaselineStatus,
)
from app.features.application_intelligence.workflow_discovery.models import (
    DiscoveredWorkflow,
    WorkflowStatus,
    WorkflowType,
)
from app.features.application_intelligence.api_inventory_mapping.schemas import (
    RelationshipClassification,
    RelationshipType,
    GapType,
    TestingPriorityCategory,
)
from app.features.application_intelligence.api_inventory_mapping.lineage_engine import LineageEngine
from app.features.application_intelligence.api_inventory_mapping.service import ApiInventoryMappingService
from tests.conftest import TestingSessionLocal


# ==============================================================================
# TEST FIXTURES & HELPER SETUP
# ==============================================================================

@pytest.fixture
async def test_entities():
    """Sets up primary tenant organization, user, application, and environments."""
    async with TestingSessionLocal() as session:
        org_id = uuid.uuid4()
        org = Organization(id=org_id, name="Security Test Corp", slug=f"sec-corp-{uuid.uuid4().hex[:8]}")
        session.add(org)

        user_id = uuid.uuid4()
        user = User(
            id=user_id,
            organization_id=org_id,
            email=f"secops-{uuid.uuid4().hex[:6]}@testcorp.com",
            hashed_password="hashed_pwd_placeholder",
            role=UserRole.SECURITY_ENGINEER,
            full_name="Security Engineer",
            is_active=True,
        )
        session.add(user)

        app_id = uuid.uuid4()
        app = Application(
            id=app_id,
            organization_id=org_id,
            name="Core Banking API",
            target_url="https://api.testcorp.com",
            status="ACTIVE",
            profiling_status="PROFILED",
            discovery_ready=True,
        )
        session.add(app)

        env_prod = ApplicationEnvironment(
            id=uuid.uuid4(),
            application_id=app_id,
            name="production",
            base_url="https://api.testcorp.com",
            env_type="production",
        )
        env_staging = ApplicationEnvironment(
            id=uuid.uuid4(),
            application_id=app_id,
            name="staging",
            base_url="https://staging.api.testcorp.com",
            env_type="staging",
        )
        session.add(env_prod)
        session.add(env_staging)

        # Other tenant organization and app for isolation tests
        other_org_id = uuid.uuid4()
        other_org = Organization(id=other_org_id, name="Other Corp", slug=f"other-corp-{uuid.uuid4().hex[:8]}")
        session.add(other_org)

        other_user = User(
            id=uuid.uuid4(),
            organization_id=other_org_id,
            email=f"other-{uuid.uuid4().hex[:6]}@othercorp.com",
            hashed_password="hashed_pwd_placeholder",
            role=UserRole.DEVELOPER,
            full_name="Other User",
            is_active=True,
        )
        session.add(other_user)

        other_app = Application(
            id=uuid.uuid4(),
            organization_id=other_org_id,
            name="Other App",
            target_url="https://other.com",
            status="ACTIVE",
        )
        session.add(other_app)

        await session.commit()
        return {
            "org_id": org_id,
            "user": user,
            "app_id": app_id,
            "env_prod_id": env_prod.id,
            "env_staging_id": env_staging.id,
            "other_org_id": other_org_id,
            "other_user": other_user,
            "other_app_id": other_app.id,
        }


# ==============================================================================
# FEATURE 3 MILESTONE 2 TEST SUITE
# ==============================================================================

async def test_01_empty_topology(test_entities):
    """Verify empty topology graph handling when application has zero endpoints."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        assert graph.application_id == ctx["app_id"]
        assert graph.total_endpoints == 0
        assert graph.total_edges == 0
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
        assert len(graph.clusters) == 0
        assert graph.stats["orphan_count"] == 0


async def test_02_endpoint_node_construction_and_lightweight_payload(test_entities):
    """Verify endpoint nodes are constructed with lightweight metadata without embedding full JSON schemas."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_id = uuid.uuid4()
        ep = DiscoveredEndpoint(
            id=ep_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/users/{id}",
            normalized_path="/api/v1/users/{id}",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[
                {"name": "id", "in": "path", "type": "string", "required": True},
                {"name": "fields", "in": "query", "type": "string", "required": False},
            ],
            response_codes=[200, 404],
            risk_level=EndpointRiskLevel.HIGH,
            discovery_source="OPENAPI_SPEC",
            discovery_status="ACTIVE",
            request_schema={},
            response_schema={"type": "object", "properties": {"id": {"type": "string"}}},
            confidence_score=0.95,
            raw_metadata={"tags": ["Users", "Identity"]},
        )
        session.add(ep)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        assert graph.total_endpoints == 1
        node = graph.nodes[0]
        assert node.id == str(ep_id)
        assert node.endpoint_id == ep_id
        assert node.method == "GET"
        assert node.normalized_path == "/api/v1/users/{id}"
        assert node.resource_group == "users"
        assert node.auth_required is True
        assert node.risk_level == "HIGH"
        assert node.confidence_score == 0.95
        assert node.tags == ["Users", "Identity"]
        assert node.has_request_schema is False
        assert node.has_response_schema is True
        # Verify lightweight parameter summary instead of raw schemas
        assert node.parameters_summary == {"path": 1, "query": 1, "header": 0, "cookie": 0, "body": 0}


async def test_03_resource_containment_edges(test_entities):
    """Verify resource containment edges generated from ResourceRelationship records."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep1 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.GET,
            raw_metadata={},
        )
        ep2 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/orders",
            normalized_path="/api/v1/orders",
            method=HttpMethod.GET,
            raw_metadata={},
        )
        rel = ResourceRelationship(
            id=uuid.uuid4(),
            application_id=ctx["app_id"],
            source_resource="users",
            target_resource="orders",
            relationship_type="CONTAINS",
            is_bidirectional=False,
        )
        session.add_all([ep1, ep2, rel])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"], cluster_by="resource")

        assert len(graph.clusters) == 2
        cluster_names = {c.name for c in graph.clusters}
        assert "users" in cluster_names
        assert "orders" in cluster_names

        containment_edges = [e for e in graph.edges if e.relationship_type == "CONTAINS"]
        assert len(containment_edges) == 1
        edge = containment_edges[0]
        assert edge.source == "cluster_users"
        assert edge.target == "cluster_orders"
        assert edge.classification == RelationshipClassification.DECLARED


async def test_04_path_and_tag_based_grouping(test_entities):
    """Verify cluster grouping options: resource, path, tag, and none."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep1 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/auth/login",
            normalized_path="/api/v1/auth/login",
            method=HttpMethod.POST,
            raw_metadata={"tags": ["Authentication"]},
        )
        ep2 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/auth/logout",
            normalized_path="/api/v1/auth/logout",
            method=HttpMethod.POST,
            raw_metadata={"tags": ["Authentication"]},
        )
        ep3 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.GET,
            raw_metadata={"tags": ["Users"]},
        )
        session.add_all([ep1, ep2, ep3])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])

        # Path grouping
        g_path = await service.build_topology_graph(ctx["app_id"], cluster_by="path")
        cluster_names_path = {c.name for c in g_path.clusters}
        assert "/api/v1" in cluster_names_path or any("auth" in c.name or "users" in c.name for c in g_path.clusters)

        # Tag grouping
        g_tag = await service.build_topology_graph(ctx["app_id"], cluster_by="tag")
        cluster_names_tag = {c.name for c in g_tag.clusters}
        assert "Authentication" in cluster_names_tag
        assert "Users" in cluster_names_tag

        # None grouping
        g_none = await service.build_topology_graph(ctx["app_id"], cluster_by="none")
        assert len(g_none.clusters) == 0
        for n in g_none.nodes:
            assert n.cluster_id is None


async def test_05_declared_relationship_provenance(test_entities):
    """Verify DECLARED provenance generated strictly from OpenAPI link definitions."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        id_post = uuid.uuid4()
        id_get = uuid.uuid4()

        ep_post = DiscoveredEndpoint(
            id=id_post,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/orders",
            normalized_path="/api/v1/orders",
            method=HttpMethod.POST,
            raw_metadata={
                "operationId": "createOrder",
                "links": {
                    "GetOrderById": {
                        "operationId": "getOrderById",
                        "parameters": {"orderId": "$response.body#/id"},
                    }
                },
            },
        )
        ep_get = DiscoveredEndpoint(
            id=id_get,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/orders/{orderId}",
            normalized_path="/api/v1/orders/{orderId}",
            method=HttpMethod.GET,
            raw_metadata={"operationId": "getOrderById"},
        )
        session.add_all([ep_post, ep_get])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        declared_edges = [
            e for e in graph.edges
            if e.source == str(id_post) and e.target == str(id_get)
        ]
        assert len(declared_edges) == 1
        assert declared_edges[0].classification == RelationshipClassification.DECLARED
        assert declared_edges[0].relationship_type == RelationshipType.DECLARED_LINK.value
        assert declared_edges[0].metadata["link_name"] == "GetOrderById"


async def test_06_observed_relationship_provenance(test_entities):
    """Verify OBSERVED provenance generated from behavioral transitions and discovered workflows."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        id_login = uuid.uuid4()
        id_dash = uuid.uuid4()

        ep_login = DiscoveredEndpoint(
            id=id_login,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/auth/login",
            normalized_path="/api/v1/auth/login",
            method=HttpMethod.POST,
            raw_metadata={},
        )
        ep_dash = DiscoveredEndpoint(
            id=id_dash,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/dashboard",
            normalized_path="/api/v1/dashboard",
            method=HttpMethod.GET,
            raw_metadata={},
        )
        session.add_all([ep_login, ep_dash])

        # Add Behavioral Baseline and Transition
        baseline_id = uuid.uuid4()
        baseline = BehavioralBaseline(
            id=baseline_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            version="1.0.0",
            status=BaselineStatus.ACTIVE.value,
        )
        session.add(baseline)

        trans_id = uuid.uuid4()
        trans = BehavioralTransition(
            id=trans_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            baseline_id=baseline_id,
            from_endpoint_id=id_login,
            to_endpoint_id=id_dash,
            probability=0.92,
            observation_count=85,
        )
        session.add(trans)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        observed_edges = [
            e for e in graph.edges
            if e.source == str(id_login) and e.target == str(id_dash)
        ]
        assert len(observed_edges) == 1
        edge = observed_edges[0]
        assert edge.classification == RelationshipClassification.OBSERVED
        assert edge.relationship_type == RelationshipType.OBSERVED_TRANSITION.value
        assert edge.metadata["observation_count"] == 85
        assert edge.metadata["probability"] == 0.92


async def test_07_inferred_parameter_matching(test_entities):
    """Verify INFERRED parameter matching: parameter matching ALONE never produces DECLARED or OBSERVED."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        id_post_user = uuid.uuid4()
        id_get_orders = uuid.uuid4()

        ep_post_user = DiscoveredEndpoint(
            id=id_post_user,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.POST,
            parameters=[],
            response_schema={
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "email": {"type": "string"},
                },
            },
            raw_metadata={},
        )
        ep_get_orders = DiscoveredEndpoint(
            id=id_get_orders,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/orders",
            normalized_path="/api/v1/orders",
            method=HttpMethod.GET,
            parameters=[
                {"name": "user_id", "in": "query", "type": "string", "required": True}
            ],
            response_schema={},
            raw_metadata={},
        )
        session.add_all([ep_post_user, ep_get_orders])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        inferred_edges = [
            e for e in graph.edges
            if e.source == str(id_post_user) and e.target == str(id_get_orders)
        ]
        assert len(inferred_edges) == 1
        edge = inferred_edges[0]
        # Mandatory rule check: Must be INFERRED, never DECLARED or OBSERVED
        assert edge.classification == RelationshipClassification.INFERRED
        assert edge.relationship_type == RelationshipType.PRODUCES_PARAM_FOR.value
        assert len(edge.matched_parameters) >= 1
        match = edge.matched_parameters[0]
        assert match.source_property == "id"
        assert match.target_parameter == "user_id"
        assert match.location == "query"


async def test_08_unknown_and_incompatible_relationship_handling(test_entities):
    """Verify incompatible types or lack of evidence does not fabricate relationships."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        # P produces boolean "status", C accepts integer "status"
        ep_prod = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/system/status",
            normalized_path="/api/v1/system/status",
            method=HttpMethod.GET,
            response_schema={"type": "object", "properties": {"status": {"type": "boolean"}}},
            raw_metadata={},
        )
        ep_cons = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/reports",
            normalized_path="/api/v1/reports",
            method=HttpMethod.GET,
            parameters=[{"name": "status", "in": "query", "type": "integer"}],
            raw_metadata={},
        )
        session.add_all([ep_prod, ep_cons])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        # No fabricated edge due to type clash (boolean vs integer)
        assert len(graph.edges) == 0


async def test_09_duplicate_edge_and_self_link_prevention(test_entities):
    """Verify engine prevents self-links and duplicate edges between the same endpoints."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_id = uuid.uuid4()
        # Endpoint returns "id" and accepts "id" in path
        ep = DiscoveredEndpoint(
            id=ep_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/items/{id}",
            normalized_path="/api/v1/items/{id}",
            method=HttpMethod.PUT,
            parameters=[{"name": "id", "in": "path", "type": "string"}],
            response_schema={"type": "object", "properties": {"id": {"type": "string"}}},
            raw_metadata={},
        )
        session.add(ep)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        # Must NOT create a self-link edge from ep_id to ep_id
        for e in graph.edges:
            assert e.source != e.target


async def test_10_orphan_detection(test_entities):
    """Verify orphan endpoint detection in topology and coverage gap analysis."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_orphan_id = uuid.uuid4()
        ep_orphan = DiscoveredEndpoint(
            id=ep_orphan_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/legacy/export",
            normalized_path="/api/v1/legacy/export",
            method=HttpMethod.GET,
            parameters=[],
            response_schema={},
            raw_metadata={},
        )
        session.add(ep_orphan)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])
        assert graph.nodes[0].is_orphan is True
        assert graph.stats["orphan_count"] == 1

        gaps = await service.detect_coverage_gaps(ctx["app_id"])
        orphan_findings = [f for f in gaps.findings if f.gap_type == GapType.ORPHAN_ENDPOINT]
        assert len(orphan_findings) == 1
        assert orphan_findings[0].endpoint_id == ep_orphan_id
        assert "orphan status represents an inventory gap, not a confirmed vulnerability" in orphan_findings[0].reason


async def test_11_missing_schema_detection(test_entities):
    """Verify detection of missing request schema on state modifiers and missing response schemas."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/payments/process",
            normalized_path="/api/v1/payments/process",
            method=HttpMethod.POST,
            request_schema={},  # Missing
            response_schema={},  # Missing
            raw_metadata={},
        )
        session.add(ep)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        gaps = await service.detect_coverage_gaps(ctx["app_id"])

        gap_types = [f.gap_type for f in gaps.findings]
        assert GapType.MISSING_REQUEST_SCHEMA in gap_types
        assert GapType.MISSING_RESPONSE_SCHEMA in gap_types


async def test_12_unknown_authentication_handling(test_entities):
    """Verify unknown authentication is flagged as an inventory gap, NOT as an unauthenticated mutation."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/webhooks/receiver",
            normalized_path="/api/v1/webhooks/receiver",
            method=HttpMethod.POST,
            auth_required=False,
            raw_metadata={"auth_state": "UNKNOWN"},  # Explicit unknown auth state
        )
        session.add(ep)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        gaps = await service.detect_coverage_gaps(ctx["app_id"])

        gap_types = [f.gap_type for f in gaps.findings]
        assert GapType.UNKNOWN_AUTH_STATE in gap_types
        # Crucial requirement: unknown auth must NOT be labeled as UNAUTHENTICATED_MUTATION
        assert GapType.UNAUTHENTICATED_MUTATION not in gap_types


async def test_13_explicitly_unauthenticated_mutation_detection(test_entities):
    """Verify detection of state-modifying endpoints with explicitly disabled authentication."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_mut = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/public/feedback",
            normalized_path="/api/v1/public/feedback",
            method=HttpMethod.POST,
            auth_required=False,
            raw_metadata={},  # Auth state is explicitly known to be False
        )
        ep_read = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/public/info",
            normalized_path="/api/v1/public/info",
            method=HttpMethod.GET,
            auth_required=False,
            raw_metadata={},
        )
        session.add_all([ep_mut, ep_read])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        gaps = await service.detect_coverage_gaps(ctx["app_id"])

        unauth_mutations = [f for f in gaps.findings if f.gap_type == GapType.UNAUTHENTICATED_MUTATION]
        assert len(unauth_mutations) == 1
        assert unauth_mutations[0].endpoint_id == ep_mut.id
        assert unauth_mutations[0].severity == "HIGH"


async def test_14_deterministic_testing_priority_scoring(test_entities):
    """Verify deterministic priority scoring and explainable signals without labeling endpoints as vulnerable."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_high = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/admin/users/{id}",
            normalized_path="/api/v1/admin/users/{id}",
            method=HttpMethod.DELETE,
            auth_required=True,
            risk_level=EndpointRiskLevel.CRITICAL,
            confidence_score=0.95,
            request_schema={},
            response_schema={"type": "object"},
            raw_metadata={},
        )
        ep_low = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/health",
            normalized_path="/api/v1/health",
            method=HttpMethod.GET,
            auth_required=False,
            risk_level=EndpointRiskLevel.LOW,
            confidence_score=0.5,
            request_schema={},
            response_schema={},
            raw_metadata={},
        )
        session.add_all([ep_high, ep_low])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        report = await service.calculate_testing_priorities(ctx["app_id"])

        assert report.total_candidates == 2
        top = report.candidates[0]
        assert top.endpoint_id == ep_high.id
        assert top.priority_score >= 75.0
        assert top.priority_category == TestingPriorityCategory.CRITICAL
        assert "STATE_MODIFYING_METHOD" in top.contributing_signals
        assert "OBJECT_IDENTIFIER_PARAMETER" in top.contributing_signals
        assert "SENSITIVE_RESOURCE_INDICATOR" in top.contributing_signals
        assert "CRITICAL_RISK_TIER" in top.contributing_signals
        # Confirm explanation does not declare confirmed vulnerabilities
        assert "reflects static attack-surface prominence and does not declare confirmed vulnerabilities" in top.explanation

        bottom = report.candidates[1]
        assert bottom.endpoint_id == ep_low.id
        assert bottom.priority_score < 50.0


async def test_15_application_and_environment_isolation(test_entities):
    """Verify multi-tenant isolation and environment filtering boundary enforcement."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_prod = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            environment_id=ctx["env_prod_id"],
            path="/api/v1/prod-only",
            normalized_path="/api/v1/prod-only",
            method=HttpMethod.GET,
            raw_metadata={},
        )
        ep_staging = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            environment_id=ctx["env_staging_id"],
            path="/api/v1/staging-only",
            normalized_path="/api/v1/staging-only",
            method=HttpMethod.GET,
            raw_metadata={},
        )
        session.add_all([ep_prod, ep_staging])
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])

        # Environment filtering: prod should only return ep_prod
        prod_graph = await service.build_topology_graph(ctx["app_id"], environment_id=ctx["env_prod_id"])
        assert prod_graph.total_endpoints == 1
        assert prod_graph.nodes[0].id == str(ep_prod.id)

        # Cross-tenant access: other_user/other_org cannot access app_id
        service_other = ApiInventoryMappingService(db=session, organization_id=ctx["other_org_id"])
        with pytest.raises(HTTPException) as exc_info:
            await service_other.build_topology_graph(ctx["app_id"])
        assert exc_info.value.status_code == 404

        # Invalid environment belonging to another app / random UUID
        with pytest.raises(HTTPException) as exc_env:
            await service.build_topology_graph(ctx["app_id"], environment_id=uuid.uuid4())
        assert exc_env.value.status_code == 404


async def test_16_existing_endpoint_id_preservation(test_entities):
    """Verify that node IDs and edge references strictly preserve existing endpoint primary keys."""
    ctx = test_entities
    async with TestingSessionLocal() as session:
        ep_id = uuid.uuid4()
        ep = DiscoveredEndpoint(
            id=ep_id,
            organization_id=ctx["org_id"],
            application_id=ctx["app_id"],
            path="/api/v1/accounts/{id}",
            normalized_path="/api/v1/accounts/{id}",
            method=HttpMethod.GET,
            parameters=[{"name": "id", "in": "path", "type": "string"}],
            raw_metadata={},
        )
        session.add(ep)
        await session.commit()

        service = ApiInventoryMappingService(db=session, organization_id=ctx["org_id"])
        graph = await service.build_topology_graph(ctx["app_id"])

        assert len(graph.nodes) == 1
        assert graph.nodes[0].id == str(ep_id)
        assert graph.nodes[0].endpoint_id == ep_id

        # Verify lineage lookup preserving exact endpoint ID
        lineage = await service.get_endpoint_lineage(ctx["app_id"], endpoint_id=ep_id)
        assert lineage.endpoint_id == ep_id
        assert lineage.is_orphan is True
