import os
import uuid
import pytest
from datetime import datetime, timezone
from sqlalchemy import select, text
from alembic.config import Config
from alembic import command

from tests.conftest import TestingSessionLocal, test_engine
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from app.models.security_test import AttackPlan, SecurityTest
from app.features.application_intelligence.behavioral_digital_twin.models import (
    BehavioralObservation,
    BehavioralBaseline,
    BehavioralTransition,
    BehavioralAnomaly,
)
from app.features.application_intelligence.workflow_discovery.models import (
    DiscoveredWorkflow,
    WorkflowType,
    WorkflowStatus,
)
from shared.enums.common import (
    UserRole,
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
    SpecType,
    SafetyClassification,
    SecurityTestStatus,
    ScanStatus,
)


# ==============================================================================
# FIXTURES
# ==============================================================================

@pytest.fixture
async def sample_org():
    async with TestingSessionLocal() as session:
        org = Organization(
            name="Feature 2 Milestone 2 Test Org",
            slug=f"f2-m2-org-{uuid.uuid4().hex[:8]}",
            is_active=True,
        )
        session.add(org)
        await session.commit()
        await session.refresh(org)
        return org


@pytest.fixture
async def sample_app(sample_org):
    async with TestingSessionLocal() as session:
        app = Application(
            organization_id=sample_org.id,
            name="F2 Discovery App",
            target_url="https://api.discovery-test.com",
            description="Testing Feature 2 Endpoint Discovery",
        )
        session.add(app)
        await session.commit()
        await session.refresh(app)
        return app


@pytest.fixture
async def sample_env(sample_app):
    async with TestingSessionLocal() as session:
        env = ApplicationEnvironment(
            application_id=sample_app.id,
            name="staging",
            base_url="https://staging.discovery-test.com",
            env_type="staging",
        )
        session.add(env)
        await session.commit()
        await session.refresh(env)
        return env


# ==============================================================================
# 1. MODEL CREATION & DEFAULT TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_discovered_endpoint_creation_and_defaults(sample_org, sample_app, sample_env):
    """Verify DiscoveredEndpoint creates successfully with approved fields and defaults."""
    async with TestingSessionLocal() as session:
        endpoint = DiscoveredEndpoint(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            environment_id=sample_env.id,
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            method=HttpMethod.GET,
            auth_required=True,
            parameters=[{"name": "page", "location": "query", "param_type": "integer"}],
            response_codes=[200, 401],
            risk_level=EndpointRiskLevel.LOW,
            raw_metadata={"tags": ["users"]},
        )
        session.add(endpoint)
        await session.commit()
        await session.refresh(endpoint)

        assert endpoint.id is not None
        assert endpoint.organization_id == sample_org.id
        assert endpoint.application_id == sample_app.id
        assert endpoint.environment_id == sample_env.id
        assert endpoint.path == "/api/v1/users"
        assert endpoint.normalized_path == "/api/v1/users"
        assert endpoint.method == HttpMethod.GET
        assert endpoint.auth_required is True
        assert endpoint.discovery_source == "MANUAL"
        assert endpoint.discovery_status == "ACTIVE"
        assert endpoint.confidence_score == 1.0
        assert endpoint.request_schema == {}
        assert endpoint.response_schema == {}
        assert endpoint.last_seen_at is None


@pytest.mark.asyncio
async def test_discovered_endpoint_nullable_environment(sample_org, sample_app):
    """Verify DiscoveredEndpoint works correctly when environment_id is None."""
    async with TestingSessionLocal() as session:
        endpoint = DiscoveredEndpoint(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            environment_id=None,
            path="/health",
            normalized_path="/health",
            method=HttpMethod.GET,
        )
        session.add(endpoint)
        await session.commit()
        await session.refresh(endpoint)

        assert endpoint.id is not None
        assert endpoint.environment_id is None


@pytest.mark.asyncio
async def test_api_specification_creation_and_defaults(sample_org, sample_app):
    """Verify ApiSpecification model creation, fields and defaults."""
    async with TestingSessionLocal() as session:
        spec = ApiSpecification(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            spec_type="OPENAPI_V3",
            version="3.0.1",
            title="Petstore API",
            raw_spec={"openapi": "3.0.1", "info": {"title": "Petstore"}},
            source_url="https://api.example.com/openapi.json",
            checksum_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            endpoints_count=15,
        )
        session.add(spec)
        await session.commit()
        await session.refresh(spec)

        assert spec.id is not None
        assert spec.organization_id == sample_org.id
        assert spec.application_id == sample_app.id
        assert spec.spec_type == "OPENAPI_V3"
        assert spec.version == "3.0.1"
        assert spec.title == "Petstore API"
        assert spec.raw_spec["openapi"] == "3.0.1"
        assert spec.checksum_sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert spec.endpoints_count == 15
        assert spec.created_at is not None
        assert spec.updated_at is not None


# ==============================================================================
# 2. VALIDATION TESTS
# ==============================================================================

def test_confidence_score_validation():
    """Verify confidence score must be between 0.0 and 1.0."""
    ep = DiscoveredEndpoint(path="/test", normalized_path="/test")

    ep.confidence_score = 0.0
    assert ep.confidence_score == 0.0

    ep.confidence_score = 0.85
    assert ep.confidence_score == 0.85

    ep.confidence_score = 1.0
    assert ep.confidence_score == 1.0

    with pytest.raises(ValueError, match="confidence_score must be between 0.0 and 1.0"):
        ep.confidence_score = 1.05

    with pytest.raises(ValueError, match="confidence_score must be between 0.0 and 1.0"):
        ep.confidence_score = -0.1


def test_normalized_path_validation():
    """Verify normalized_path length and non-emptiness constraints."""
    ep = DiscoveredEndpoint(path="/test", normalized_path="/test")

    with pytest.raises(ValueError, match="normalized_path cannot be empty"):
        ep.normalized_path = ""

    with pytest.raises(ValueError, match="normalized_path cannot be empty"):
        ep.normalized_path = "   "

    with pytest.raises(ValueError, match="normalized_path exceeds maximum length of 500"):
        ep.normalized_path = "/" + "a" * 505


def test_discovery_source_and_status_validation():
    """Verify valid discovery source and status values."""
    ep = DiscoveredEndpoint(path="/test", normalized_path="/test")

    # Valid sources
    for src in DiscoverySource:
        ep.discovery_source = src.value
        assert ep.discovery_source == src.value

    # Invalid source
    with pytest.raises(ValueError, match="Invalid discovery_source"):
        ep.discovery_source = "INVALID_SOURCE"

    # Valid statuses
    for st in DiscoveryStatus:
        ep.discovery_status = st.value
        assert ep.discovery_status == st.value

    # Invalid status
    with pytest.raises(ValueError, match="Invalid discovery_status"):
        ep.discovery_status = "UNKNOWN_STATUS"


def test_api_specification_validation():
    """Verify ApiSpecification model validation."""
    spec = ApiSpecification(checksum_sha256="abc123", raw_spec={})

    # Valid spec types
    for st in SpecType:
        spec.spec_type = st.value
        assert spec.spec_type == st.value

    with pytest.raises(ValueError, match="Invalid spec_type"):
        spec.spec_type = "INVALID_SPEC"

    with pytest.raises(ValueError, match="endpoints_count must be non-negative"):
        spec.endpoints_count = -1

    with pytest.raises(ValueError, match="checksum_sha256 cannot be empty"):
        spec.checksum_sha256 = ""


def test_ownership_consistency_validation(sample_org, sample_app):
    """Verify ownership consistency between application and organization."""
    other_org_id = uuid.uuid4()

    # Assigning application with conflicting organization_id raises ValueError
    ep = DiscoveredEndpoint(
        organization_id=other_org_id,
        path="/test",
        normalized_path="/test",
    )
    with pytest.raises(ValueError, match="Organization ID mismatch"):
        ep.application = sample_app

    # When application is set without organization_id, organization_id is populated from application
    ep2 = DiscoveredEndpoint(path="/test2", normalized_path="/test2")
    ep2.application = sample_app
    assert ep2.organization_id == sample_app.organization_id


def test_environment_application_consistency(sample_app, sample_env):
    """Verify environment belongs to the same application."""
    other_app_id = uuid.uuid4()

    ep = DiscoveredEndpoint(
        application_id=other_app_id,
        path="/test",
        normalized_path="/test",
    )
    with pytest.raises(ValueError, match="Application ID mismatch"):
        ep.environment = sample_env


# ==============================================================================
# 3. RELATIONSHIPS & CASCADE TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_relationships_navigation(sample_org, sample_app, sample_env):
    """Verify navigation through application, organization, environment, and specifications."""
    async with TestingSessionLocal() as session:
        # Create endpoint
        endpoint = DiscoveredEndpoint(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            environment_id=sample_env.id,
            path="/api/v1/orders",
            normalized_path="/api/v1/orders",
            method=HttpMethod.POST,
        )
        # Create specification
        spec = ApiSpecification(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            spec_type="OPENAPI_V3",
            title="Orders API",
            raw_spec={"paths": {"/orders": {}}},
            checksum_sha256="abc123orderhash",
            endpoints_count=1,
        )
        session.add_all([endpoint, spec])
        await session.commit()

        # Query application with relationships
        from sqlalchemy.orm import selectinload
        stmt = (
            select(Application)
            .options(selectinload(Application.endpoints), selectinload(Application.specifications))
            .where(Application.id == sample_app.id)
        )
        res = await session.execute(stmt)
        app = res.scalars().first()

        # Check endpoints and specifications relationships
        assert any(e.path == "/api/v1/orders" for e in app.endpoints)
        assert any(s.title == "Orders API" for s in app.specifications)


# ==============================================================================
# 4. DOWNSTREAM INTEGRATION COMPATIBILITY TESTS (Features 4, 5, 6 & Security Tests)
# ==============================================================================

@pytest.mark.asyncio
async def test_downstream_foreign_keys_compatibility(sample_org, sample_app):
    """Verify downstream features (Feature 4, 5, and Security Tests) foreign keys stay 100% compatible."""
    async with TestingSessionLocal() as session:
        # 1. Create endpoint
        ep = DiscoveredEndpoint(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            path="/api/v1/auth/login",
            normalized_path="/api/v1/auth/login",
            method=HttpMethod.POST,
        )
        session.add(ep)
        await session.commit()
        await session.refresh(ep)

        # 2. Security Test referencing endpoint_id
        from app.models.scan import Scan
        scan = Scan(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            status=ScanStatus.QUEUED,
        )
        session.add(scan)
        await session.commit()
        await session.refresh(scan)

        plan = AttackPlan(
            application_id=sample_app.id,
            scan_id=scan.id,
            status="APPROVED",
            scenarios=[],
        )
        session.add(plan)
        await session.commit()
        await session.refresh(plan)

        sec_test = SecurityTest(
            plan_id=plan.id,
            endpoint_id=ep.id,
            test_category="AUTH_BYPASS",
            test_parameters={},
            safety_classification=SafetyClassification.LOW_RISK_PROBE,
            status=SecurityTestStatus.PENDING,
        )
        session.add(sec_test)

        # 3. Feature 4 BehavioralObservation referencing endpoint_id
        obs = BehavioralObservation(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            endpoint_id=ep.id,
            method="POST",
            normalized_path="/api/v1/auth/login",
            status_code=200,
            latency_ms=45.0,
            sanitized_request_schema={},
            sanitized_response_schema={},
            observed_at=datetime.now(timezone.utc),
        )
        session.add(obs)

        # Baseline for transitions
        baseline = BehavioralBaseline(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            version="1.0.0",
            status="ACTIVE",
            endpoint_profiles={},
            transition_matrix={},
        )
        session.add(baseline)
        await session.commit()
        await session.refresh(baseline)

        # 4. Feature 4 BehavioralTransition referencing from_endpoint_id / to_endpoint_id
        trans = BehavioralTransition(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            baseline_id=baseline.id,
            from_endpoint_id=ep.id,
            to_endpoint_id=ep.id,
            probability=1.0,
            observation_count=5,
        )
        session.add(trans)

        # 5. Feature 4 BehavioralAnomaly referencing endpoint_id
        anomaly = BehavioralAnomaly(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            endpoint_id=ep.id,
            anomaly_type="TIMING_ANOMALY",
            severity="MEDIUM",
            confidence=0.8,
            evidence_data={"observed_ms": 2500},
            status="OPEN",
            detected_at=datetime.now(timezone.utc),
        )
        session.add(anomaly)

        # 6. Feature 5 DiscoveredWorkflow referencing entry/terminal endpoints
        wf = DiscoveredWorkflow(
            organization_id=sample_org.id,
            application_id=sample_app.id,
            name="Authentication Flow",
            workflow_type=WorkflowType.STANDARD.value,
            status=WorkflowStatus.ACTIVE.value,
            entry_endpoint_id=ep.id,
            terminal_endpoint_id=ep.id,
            confidence_score=0.9,
            step_count=1,
            sample_count=10,
        )
        session.add(wf)

        await session.commit()

        # Query back and verify all foreign keys resolve cleanly
        sec_test_res = await session.execute(select(SecurityTest).where(SecurityTest.endpoint_id == ep.id))
        assert sec_test_res.scalars().first() is not None

        obs_res = await session.execute(select(BehavioralObservation).where(BehavioralObservation.endpoint_id == ep.id))
        assert obs_res.scalars().first() is not None

        trans_res = await session.execute(select(BehavioralTransition).where(BehavioralTransition.from_endpoint_id == ep.id))
        assert trans_res.scalars().first() is not None

        anomaly_res = await session.execute(select(BehavioralAnomaly).where(BehavioralAnomaly.endpoint_id == ep.id))
        assert anomaly_res.scalars().first() is not None

        wf_res = await session.execute(select(DiscoveredWorkflow).where(DiscoveredWorkflow.entry_endpoint_id == ep.id))
        assert wf_res.scalars().first() is not None


# ==============================================================================
# 5. MIGRATION UPGRADE, DOWNGRADE & RE-UPGRADE WITH DATA PRESERVATION
# ==============================================================================

def test_migration_lifecycle_and_data_preservation(tmp_path):
    """Test Alembic migration 013 upgrade, downgrade, re-upgrade, backfill, and duplicate resolution."""
    db_file = tmp_path / "migration_test.db"
    db_url = f"sqlite:///{db_file}"

    alembic_ini_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    migrations_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "migrations"))
    alembic_cfg = Config(alembic_ini_path)
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", migrations_dir)

    # 1. Migrate up to 012_application_profiling
    command.upgrade(alembic_cfg, "012_application_profiling")

    # 2. Seed pre-migration data into SQLite database directly
    from sqlalchemy import create_engine
    engine = create_engine(db_url)
    with engine.begin() as conn:
        org_id = str(uuid.uuid4())
        app_id = str(uuid.uuid4())
        ep1_id = str(uuid.uuid4())
        ep2_id = str(uuid.uuid4())
        ep3_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()

        # Insert organization and application
        conn.execute(text(
            f"INSERT INTO organizations (id, created_at, updated_at, name, slug, is_active) "
            f"VALUES ('{org_id}', '{now}', '{now}', 'Mig Org', 'mig-org', 1)"
        ))
        conn.execute(text(
            f"INSERT INTO applications (id, created_at, updated_at, organization_id, name, target_url, "
            f"risk_score, status, app_type, profiling_status, discovery_ready, is_archived, app_metadata) "
            f"VALUES ('{app_id}', '{now}', '{now}', '{org_id}', 'Mig App', 'https://mig.test', "
            f"0.0, 'ACTIVE', 'WEB_APP', 'UNPROFILED', 0, 0, '{{}}')"
        ))

        # Insert 3 endpoints: ep1 is unique, ep2 and ep3 are DUPLICATES on (app_id, method, path)
        conn.execute(text(
            f"INSERT INTO discovered_endpoints (id, created_at, updated_at, application_id, path, method, "
            f"auth_required, parameters, response_codes, risk_level, raw_metadata) "
            f"VALUES ('{ep1_id}', '{now}', '{now}', '{app_id}', '/api/v1/profile', 'GET', "
            f"1, '[]', '[200]', 'UNASSESSED', '{{}}')"
        ))
        conn.execute(text(
            f"INSERT INTO discovered_endpoints (id, created_at, updated_at, application_id, path, method, "
            f"auth_required, parameters, response_codes, risk_level, raw_metadata) "
            f"VALUES ('{ep2_id}', '{now}', '{now}', '{app_id}', '/api/v1/items?filter=all', 'GET', "
            f"1, '[]', '[200]', 'UNASSESSED', '{{}}')"
        ))
        conn.execute(text(
            f"INSERT INTO discovered_endpoints (id, created_at, updated_at, application_id, path, method, "
            f"auth_required, parameters, response_codes, risk_level, raw_metadata) "
            f"VALUES ('{ep3_id}', '{now}', '{now}', '{app_id}', '/api/v1/items', 'GET', "
            f"1, '[]', '[200]', 'UNASSESSED', '{{}}')"
        ))

    # 3. Upgrade to 013_endpoint_discovery
    command.upgrade(alembic_cfg, "013_endpoint_discovery")

    with engine.begin() as conn:
        # Verify backfill of organization_id
        res = conn.execute(text("SELECT id, organization_id, normalized_path FROM discovered_endpoints")).fetchall()
        assert len(res) == 3, "All 3 records must be preserved without any silent deletions!"

        for row in res:
            row_id, r_org_id, r_norm_path = row[0], row[1], row[2]
            # organization_id backfilled
            assert r_org_id == org_id
            assert r_norm_path is not None
            assert len(r_norm_path) > 0

        # Verify duplicate key reconciliation:
        # ep2 and ep3 both had path matching '/api/v1/items'
        norm_paths = [r[2] for r in res]
        assert "/api/v1/profile" in norm_paths
        assert "/api/v1/items" in norm_paths
        # Second duplicate disambiguated with #dup-
        dup_entries = [p for p in norm_paths if "#dup-" in p]
        assert len(dup_entries) == 1, "Duplicate canonical key must be disambiguated with #dup-"

        # Verify api_specifications table exists
        specs_count = conn.execute(text("SELECT COUNT(*) FROM api_specifications")).scalar()
        assert specs_count == 0

    # 4. Downgrade to 012_application_profiling
    command.downgrade(alembic_cfg, "012_application_profiling")

    with engine.begin() as conn:
        # Original records must be completely preserved after downgrade
        res_down = conn.execute(text("SELECT id, path FROM discovered_endpoints")).fetchall()
        assert len(res_down) == 3

        # api_specifications table must be dropped
        with pytest.raises(Exception):
            conn.execute(text("SELECT COUNT(*) FROM api_specifications"))

    # 5. Re-upgrade to 013_endpoint_discovery
    command.upgrade(alembic_cfg, "013_endpoint_discovery")

    with engine.begin() as conn:
        res_reup = conn.execute(text("SELECT id, organization_id, normalized_path FROM discovered_endpoints")).fetchall()
        assert len(res_reup) == 3
        specs_count = conn.execute(text("SELECT COUNT(*) FROM api_specifications")).scalar()
        assert specs_count == 0
