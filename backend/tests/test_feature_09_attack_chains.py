import uuid
from datetime import datetime, timezone
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy import select

from app.main import app
from app.models.user import Organization, User
from app.models.application import Application, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.vulnerability import Vulnerability, Evidence
from app.models.attack_chain import AttackChain
from shared.enums.common import (
    HttpMethod,
    UserRole,
    VulnerabilitySeverity,
    VulnerabilityStatus,
    AttackChainSeverity,
    EndpointRiskLevel,
)
from app.core.config import settings
from tests.conftest import TestingSessionLocal
import jwt

from app.features.attack_chains.schemas import (
    ProvenanceType,
    ChainNode,
    ChainEdge,
)
from app.features.attack_chains.provenance import (
    evaluate_composite_verification,
    compute_provenance_summary,
)
from app.features.attack_chains.choke_points import ChokePointAnalyzer


def create_token(user_id: uuid.UUID, org_id: uuid.UUID, role: UserRole) -> str:
    payload = {
        "sub": str(user_id),
        "org_id": str(org_id),
        "role": role.value if hasattr(role, "value") else str(role),
        "exp": int(datetime.now(timezone.utc).timestamp()) + 3600,
    }
    secret = getattr(settings, "JWT_SECRET_KEY", getattr(settings, "SECRET_KEY", "test-secret"))
    return jwt.encode(payload, secret, algorithm="HS256")


def auth_hdr(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def setup_chain_data():
    async with TestingSessionLocal() as db:
        org_a = Organization(id=uuid.uuid4(), name="Org Chain Alpha", slug=f"org-c-a-{uuid.uuid4().hex[:6]}")
        org_b = Organization(id=uuid.uuid4(), name="Org Chain Beta", slug=f"org-c-b-{uuid.uuid4().hex[:6]}")
        db.add_all([org_a, org_b])
        await db.flush()

        user_sec = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"sec_chain_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Chain Analyst",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        user_aud = User(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            email=f"aud_chain_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Chain Auditor",
            hashed_password="pw",
            role=UserRole.AUDITOR,
        )
        user_b = User(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            email=f"sec_b_{uuid.uuid4().hex[:6]}@example.com",
            full_name="Beta Sec",
            hashed_password="pw",
            role=UserRole.SECURITY_ENGINEER,
        )
        db.add_all([user_sec, user_aud, user_b])
        await db.flush()

        app_a = Application(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            name="Chain Target App",
            target_url="https://chain.internal.local",
            risk_score=60.0,
            status="ACTIVE",
        )
        db.add(app_a)
        await db.flush()

        # Endpoints for App A
        ep1 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            path="/api/v1/login",
            method=HttpMethod.POST,
            auth_required=False,
            parameters=[],
            response_codes=[200],
            risk_level=EndpointRiskLevel.LOW,
            confidence_score=1.0,
        )
        ep2 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            path="/api/v1/users/{id}",
            normalized_path="/api/v1/users/{id}",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[{"name": "id", "location": "path", "type": "string", "required": True}],
            response_codes=[200, 401, 403],
            risk_level=EndpointRiskLevel.HIGH,
            confidence_score=0.95,
        )
        ep3 = DiscoveredEndpoint(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            application_id=app_a.id,
            path="/api/v1/admin/database-export",
            normalized_path="/api/v1/admin/database-export",
            method=HttpMethod.POST,
            auth_required=True,
            parameters=[],
            response_codes=[200, 401, 403],
            risk_level=EndpointRiskLevel.CRITICAL,
            confidence_score=0.9,
        )
        db.add_all([ep1, ep2, ep3])
        await db.flush()

        # Lineage relationship: ep2 -> ep3
        rel = ResourceRelationship(
            id=uuid.uuid4(),
            source_endpoint_id=ep2.id,
            target_endpoint_id=ep3.id,
            relationship_type="DATA_FLOW",
            confidence=0.9,
            provenance="DECLARED",
        )
        db.add(rel)
        await db.flush()

        # Vulnerability on ep2 (BOLA)
        vuln = Vulnerability(
            id=uuid.uuid4(),
            endpoint_id=ep2.id,
            vulnerability_type="BOLA",
            severity=VulnerabilitySeverity.HIGH,
            status=VulnerabilityStatus.CONFIRMED,
            title="Broken Object Level Authorization on User Resource",
            description="Differential testing confirmed cross-user record access.",
        )
        db.add(vuln)
        await db.flush()

        ev = Evidence(
            id=uuid.uuid4(),
            vulnerability_id=vuln.id,
            proof_data={"assertion": "Confirmed differential access", "access_decision": "ACCESS_GRANTED"},
        )
        db.add(ev)
        await db.commit()

        return {
            "org_a": org_a,
            "org_b": org_b,
            "user_sec": user_sec,
            "user_aud": user_aud,
            "user_b": user_b,
            "app_a": app_a,
            "ep1": ep1,
            "ep2": ep2,
            "ep3": ep3,
            "rel": rel,
            "vuln": vuln,
            "evidence": ev,
        }


def test_01_provenance_labels_supported():
    """Verify that exactly the 5 defined provenance types are recognized and serializable."""
    expected = {"OBSERVED", "VERIFIED", "INFERRED", "HYPOTHETICAL", "DISPUTED"}
    actual = {p.value for p in ProvenanceType}
    assert actual == expected

    node = ChainNode(
        id="n1",
        label="Test Node",
        step_type="DISCOVERY",
        provenance=ProvenanceType.VERIFIED,
    )
    assert node.provenance == ProvenanceType.VERIFIED

    summary = compute_provenance_summary([node], [])
    assert summary["VERIFIED"] == 1
    assert summary["INFERRED"] == 0


def test_02_composite_verification_invariant():
    """
    Verify Composite Verification Invariant:
    A multi-stage attack path is marked VERIFIED (is_verified = True)
    IF AND ONLY IF every constituent node AND every connecting edge
    carries independent ProvenanceType.VERIFIED proof.
    """
    v_node1 = ChainNode(id="n1", label="Stage 1", step_type="AUTH", provenance=ProvenanceType.VERIFIED)
    v_node2 = ChainNode(id="n2", label="Stage 2", step_type="BOLA", provenance=ProvenanceType.VERIFIED)
    v_edge = ChainEdge(id="e1", source="n1", target="n2", description="Verified pivot", provenance=ProvenanceType.VERIFIED)

    # 1. Pure verified graph
    assert evaluate_composite_verification([v_node1, v_node2], [v_edge]) is True

    # 2. Graph with an INFERRED edge -> MUST evaluate to False
    inferred_edge = ChainEdge(id="e2", source="n1", target="n2", description="Inferred pivot", provenance=ProvenanceType.INFERRED)
    assert evaluate_composite_verification([v_node1, v_node2], [inferred_edge]) is False

    # 3. Graph with an OBSERVED node and VERIFIED edge -> MUST evaluate to False
    obs_node = ChainNode(id="n3", label="Observed Recon", step_type="DISCOVERY", provenance=ProvenanceType.OBSERVED)
    assert evaluate_composite_verification([obs_node, v_node2], [v_edge]) is False

    # 4. Graph with a HYPOTHETICAL node -> MUST evaluate to False
    hyp_node = ChainNode(id="n4", label="Hypothetical Step", step_type="EXPLOIT", provenance=ProvenanceType.HYPOTHETICAL)
    assert evaluate_composite_verification([hyp_node, v_node2], [v_edge]) is False

    # 5. Graph with a DISPUTED edge -> MUST evaluate to False
    disp_edge = ChainEdge(id="e3", source="n1", target="n2", description="Disputed step", provenance=ProvenanceType.DISPUTED)
    assert evaluate_composite_verification([v_node1, v_node2], [disp_edge]) is False


def test_03_deterministic_choke_point_analysis():
    """
    Verify deterministic choke point identification.
    In a diamond-shaped or bottleneck topology:
    Path 1: S1 -> BOLA_NODE -> TARGET
    Path 2: S2 -> BOLA_NODE -> TARGET
    BOLA_NODE severs both paths and must be identified as top choke point.
    """
    n_s1 = ChainNode(id="s1", label="Entry 1", step_type="DISCOVERY", endpoint="/login")
    n_s2 = ChainNode(id="s2", label="Entry 2", step_type="DISCOVERY", endpoint="/register")
    n_choke = ChainNode(
        id="choke_bola",
        label="BOLA Vulnerability",
        step_type="BOLA_READ",
        endpoint="/api/v1/users/{id}",
        severity=VulnerabilitySeverity.HIGH,
        provenance=ProvenanceType.VERIFIED,
    )
    n_target = ChainNode(
        id="target_admin",
        label="Admin Export",
        step_type="EXFILTRATION",
        endpoint="/api/v1/admin/database-export",
        severity=VulnerabilitySeverity.CRITICAL,
        provenance=ProvenanceType.INFERRED,
    )

    nodes = [n_s1, n_s2, n_choke, n_target]
    edges = [
        ChainEdge(id="e1", source="s1", target="choke_bola", description="Auth bypass", provenance=ProvenanceType.VERIFIED),
        ChainEdge(id="e2", source="s2", target="choke_bola", description="Token leak", provenance=ProvenanceType.VERIFIED),
        ChainEdge(id="e3", source="choke_bola", target="target_admin", description="Token elevation", provenance=ProvenanceType.INFERRED),
    ]

    choke_points = ChokePointAnalyzer.identify_choke_points(nodes, edges)
    assert len(choke_points) > 0

    top_choke = choke_points[0]
    assert top_choke.node_id == "choke_bola"
    assert top_choke.severed_paths_count >= 2
    assert "remediate" in top_choke.recommendation.lower()
    assert top_choke.impact_score > 60.0


@pytest.mark.asyncio
async def test_04_synthesize_chains_api_endpoint(setup_chain_data):
    data = setup_chain_data
    token = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/attack-chains/synthesize",
            headers=auth_hdr(token),
            json={"application_id": str(data["app_a"].id), "max_chains": 5},
        )
        assert res.status_code == 201
        chains = res.json()
        assert isinstance(chains, list)
        assert len(chains) >= 1

        first_chain = chains[0]
        assert "id" in first_chain
        assert first_chain["application_id"] == str(data["app_a"].id)
        assert len(first_chain["nodes"]) >= 2
        assert len(first_chain["edges"]) >= 1
        assert "provenance_summary" in first_chain
        assert "choke_points" in first_chain

        # Verify database record
        async with TestingSessionLocal() as db:
            c_stmt = select(AttackChain).where(AttackChain.id == uuid.UUID(first_chain["id"]))
            db_chain = (await db.execute(c_stmt)).scalars().first()
            assert db_chain is not None
            assert len(db_chain.nodes) == len(first_chain["nodes"])
            assert len(db_chain.edges) == len(first_chain["edges"])


@pytest.mark.asyncio
async def test_05_chain_detail_and_choke_points_api(setup_chain_data):
    data = setup_chain_data
    token_sec = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)
    token_aud = create_token(data["user_aud"].id, data["org_a"].id, UserRole.AUDITOR)
    token_b = create_token(data["user_b"].id, data["org_b"].id, UserRole.SECURITY_ENGINEER)

    # First synthesize a chain
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        synth_res = await client.post(
            "/api/v1/attack-chains/synthesize",
            headers=auth_hdr(token_sec),
            json={"application_id": str(data["app_a"].id), "max_chains": 1},
        )
        assert synth_res.status_code == 201
        chain_id = synth_res.json()[0]["id"]

        # Auditor can read chain details
        get_res = await client.get(
            f"/api/v1/attack-chains/{chain_id}",
            headers=auth_hdr(token_aud),
        )
        assert get_res.status_code == 200
        assert get_res.json()["id"] == chain_id

        # Auditor can read choke points
        cp_res = await client.get(
            f"/api/v1/attack-chains/{chain_id}/choke-points",
            headers=auth_hdr(token_aud),
        )
        assert cp_res.status_code == 200
        cp_body = cp_res.json()
        assert cp_body["chain_id"] == chain_id
        assert "choke_points" in cp_body

        # Org B tenant receives 404
        b_res = await client.get(
            f"/api/v1/attack-chains/{chain_id}",
            headers=auth_hdr(token_b),
        )
        assert b_res.status_code == 404


@pytest.mark.asyncio
async def test_06_zero_outbound_network_calls_guarantee(setup_chain_data, monkeypatch):
    """Ensure Feature 9 is strictly PASSIVE with zero outbound network calls."""
    data = setup_chain_data
    token = create_token(data["user_sec"].id, data["org_a"].id, UserRole.SECURITY_ENGINEER)

    # Disallow httpx outgoing requests during chain synthesis
    def forbidden_call(*args, **kwargs):
        raise RuntimeError("ILLEGAL OUTBOUND CALL: Feature 9 must remain strictly passive.")

    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden_call)
    monkeypatch.setattr(httpx.Client, "send", forbidden_call)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/attack-chains/synthesize",
            headers=auth_hdr(token),
            json={"application_id": str(data["app_a"].id), "max_chains": 2},
        )
        assert res.status_code == 201
        assert len(res.json()) >= 1
