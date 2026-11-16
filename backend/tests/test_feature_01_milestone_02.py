import uuid
import json
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, AsyncMock
from sqlalchemy import select, inspect

from tests.conftest import TestingSessionLocal
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment
from app.models.scope_safety import ApplicationScopePolicy
from app.models.audit import AuditLog
from shared.enums.common import UserRole
from app.features.application_intelligence.application_profiling.validator import (
    PassiveTargetValidator,
    validate_app_metadata,
    TargetValidationError,
    MetadataValidationError,
    NormalizedTarget,
    ALLOWED_METADATA_KEYS,
)
from app.features.application_intelligence.application_profiling.service import (
    ApplicationService,
    evaluate_discovery_readiness,
)


@pytest.fixture
async def sample_org():
    async with TestingSessionLocal() as session:
        org = Organization(
            name="Milestone 2 Test Org",
            slug=f"milestone2-org-{uuid.uuid4().hex[:8]}",
            is_active=True,
        )
        session.add(org)
        await session.commit()
        await session.refresh(org)
        return org


@pytest.fixture
async def sample_user(sample_org):
    async with TestingSessionLocal() as session:
        user = User(
            organization_id=sample_org.id,
            email=f"security-{uuid.uuid4().hex[:6]}@example.com",
            hashed_password="test-hashed-password",
            full_name="Security Engineer",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
        return user


# ==============================================================================
# 1. MODEL AND SCHEMA TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_application_model_new_columns(sample_org):
    """Verify Application model includes the 6 new columns with expected defaults."""
    async with TestingSessionLocal() as session:
        app = Application(
            organization_id=sample_org.id,
            name="Test App Model",
            target_url="https://api.example.com",
            description="Testing new model columns",
        )
        session.add(app)
        await session.commit()
        await session.refresh(app)

        # Assert default values
        assert app.app_type == "WEB_APP"
        assert app.profiling_status == "UNPROFILED"
        assert app.discovery_ready is False
        assert app.is_archived is False
        assert app.archived_at is None
        assert app.app_metadata == {}

        # Update columns
        now = datetime.now(timezone.utc)
        app.app_type = "REST_API"
        app.profiling_status = "DISCOVERY_READY"
        app.discovery_ready = True
        app.is_archived = True
        app.archived_at = now
        app.app_metadata = {"framework": "FastAPI", "custom_tags": ["backend"]}
        await session.commit()
        await session.refresh(app)

        assert app.app_type == "REST_API"
        assert app.profiling_status == "DISCOVERY_READY"
        assert app.discovery_ready is True
        assert app.is_archived is True
        assert app.archived_at is not None
        assert app.app_metadata == {"framework": "FastAPI", "custom_tags": ["backend"]}


@pytest.mark.asyncio
async def test_application_indexes_defined():
    """Verify table args and indexes defined on Application model."""
    table_args = getattr(Application, "__table_args__", None)
    assert table_args is not None
    index_names = [arg.name for arg in table_args if hasattr(arg, "name")]
    assert "ix_applications_org_status" in index_names


# ==============================================================================
# 2. PASSIVE TARGET VALIDATION TESTS
# ==============================================================================

def test_passive_target_validator_valid_urls():
    """Accept and normalize valid public HTTP/HTTPS URLs."""
    valid_cases = [
        ("https://api.example.com", "https://api.example.com/", "api.example.com", None),
        ("http://portal.example.com:8080/v1/auth", "http://portal.example.com:8080/v1/auth", "portal.example.com", 8080),
        ("https://app.sub.example.co.uk:443/test/", "https://app.sub.example.co.uk/test", "app.sub.example.co.uk", None),
        ("http://service.org:80/", "http://service.org/", "service.org", None),
    ]
    for raw, expected_url, expected_host, expected_port in valid_cases:
        res = PassiveTargetValidator.validate_and_normalize(raw)
        assert isinstance(res, NormalizedTarget)
        assert res.target_url == expected_url
        assert res.host == expected_host
        assert res.port == expected_port


def test_passive_target_validator_rejects_loopback_and_private_ips():
    """Reject prohibited IP literals without network calls."""
    prohibited_ips = [
        "http://127.0.0.1:8000",
        "http://127.0.0.2",
        "https://[::1]:8443",
        "http://10.0.0.1",
        "http://10.254.1.1:8080",
        "http://192.168.1.1",
        "http://172.16.0.1",
        "http://172.31.255.255",
        "http://169.254.169.254",      # AWS/GCP metadata
        "https://[fd00:ec2::254]",     # IPv6 AWS metadata
        "http://0.0.0.0",
        "http://224.0.0.1",            # Multicast
        "http://240.0.0.1",            # Reserved
    ]
    for url in prohibited_ips:
        with pytest.raises(TargetValidationError) as exc_info:
            PassiveTargetValidator.validate_and_normalize(url)
        assert "prohibited" in str(exc_info.value).lower()


def test_passive_target_validator_rejects_local_and_internal_hostnames():
    """Reject prohibited local hostnames."""
    prohibited_hosts = [
        "http://localhost",
        "http://localhost:3000",
        "http://dev.localhost",
        "http://service.local",
        "http://internal.service.lan",
        "http://db.corp",
        "http://nas.home",
        "http://metadata.google.internal",
    ]
    for url in prohibited_hosts:
        with pytest.raises(TargetValidationError) as exc_info:
            PassiveTargetValidator.validate_and_normalize(url)
        assert "prohibited" in str(exc_info.value).lower()


def test_passive_target_validator_rejects_malformed_and_unsafe_schemes():
    """Reject invalid schemes, credentials, malformed ports."""
    invalid_cases = [
        "file:///etc/passwd",
        "gopher://127.0.0.1:70",
        "ftp://example.com/file",
        "http://admin:secret@example.com",
        "https://user@example.com",
        "http://example.com:70000",
        "http://",
        "not-a-url",
        "",
        "http://example.com/has space in host",
    ]
    for url in invalid_cases:
        with pytest.raises(TargetValidationError):
            PassiveTargetValidator.validate_and_normalize(url)


def test_passive_target_validator_zero_network_io():
    """Ensure validator makes zero DNS lookups and zero HTTP requests."""
    with patch("socket.getaddrinfo") as mock_dns, patch("urllib.request.urlopen") as mock_http:
        res = PassiveTargetValidator.validate_and_normalize("https://security.example.com:9443/api")
        assert res.host == "security.example.com"
        assert res.port == 9443
        assert mock_dns.call_count == 0
        assert mock_http.call_count == 0


# ==============================================================================
# 3. METADATA VALIDATION TESTS
# ==============================================================================

def test_validate_app_metadata_valid():
    """Accept valid allowlisted metadata keys."""
    raw = {
        "framework": "Next.js",
        "tech_stack": ["React", "TypeScript", "PostgreSQL"],
        "openapi_url": "https://api.example.com/openapi.json",
        "documentation_url": "https://docs.example.com",
        "repository_url": "https://github.com/example/portal",
        "business_criticality": "HIGH",
        "custom_tags": ["customer-facing", "tier-1"],
    }
    clean = validate_app_metadata(raw)
    assert clean["framework"] == "Next.js"
    assert clean["business_criticality"] == "HIGH"
    assert len(clean["tech_stack"]) == 3
    assert len(clean["custom_tags"]) == 2


def test_validate_app_metadata_none_or_empty():
    assert validate_app_metadata(None) == {}
    assert validate_app_metadata({}) == {}


def test_validate_app_metadata_rejects_unknown_keys():
    """Reject unknown root keys."""
    raw = {
        "framework": "Django",
        "environment_tags": ["prod"],  # Not in 7-key allowlist
    }
    with pytest.raises(MetadataValidationError) as exc:
        validate_app_metadata(raw)
    assert "Unsupported metadata key(s)" in str(exc.value)


def test_validate_app_metadata_rejects_sensitive_keys():
    """Reject prohibited credential keys anywhere in dict."""
    prohibited_keys = [
        {"api_key": "12345"},
        {"secret": "my-secret"},
        {"client_secret": "xyz"},
        {"password": "secret-pass"},
        {"access_token": "token123"},
        {"auth_token": "abc"},
        {"credential": "creds"},
    ]
    for item in prohibited_keys:
        with pytest.raises(MetadataValidationError) as exc:
            validate_app_metadata(item)
        assert "prohibited sensitive credential pattern" in str(exc.value)


def test_validate_app_metadata_rejects_credential_values():
    """Reject recognizable bearer tokens, PEM keys, and high-entropy keys."""
    # Bearer token
    with pytest.raises(MetadataValidationError) as exc:
        validate_app_metadata({"custom_tags": ["bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.do_not_store_tokens"]})
    assert "Bearer token format" in str(exc.value)

    # PEM private key
    with pytest.raises(MetadataValidationError) as exc:
        validate_app_metadata({"documentation_url": "https://example.com", "framework": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."})
    assert "PEM private key block" in str(exc.value)

    # High entropy token
    with pytest.raises(MetadataValidationError) as exc:
        validate_app_metadata({"custom_tags": ["ghp_111122223333444455556666777788889999"]})
    assert "high-entropy API key" in str(exc.value)


def test_validate_app_metadata_preserves_harmless_words():
    """Accept harmless words like 'keyboard' or 'key_features' without false positives."""
    clean = validate_app_metadata({
        "framework": "Custom keyboard layout engine",
        "custom_tags": ["key_features", "keyboard-shortcuts"],
    })
    assert clean["framework"] == "Custom keyboard layout engine"
    assert clean["custom_tags"] == ["key_features", "keyboard-shortcuts"]


def test_validate_app_metadata_size_limit():
    """Reject metadata serialized size greater than 32 KB."""
    huge_tags = ["tag-" + "x" * 40 for _ in range(900)]
    huge_data = {"custom_tags": huge_tags}
    with pytest.raises(MetadataValidationError) as exc:
        validate_app_metadata(huge_data)
    # Could fail on list length or 32 KB limit
    assert "32 KB" in str(exc.value) or "custom_tags" in str(exc.value)


# ==============================================================================
# 4. REGISTRATION SERVICE TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_application_service_register_success(sample_org, sample_user):
    """Test successful application registration with scope bootstrapping and audit logging."""
    async with TestingSessionLocal() as session:
        app = await ApplicationService.register_application(
            db=session,
            name="Customer Portal",
            target_url="https://portal.example.com",
            org_id=sample_org.id,
            user_id=sample_user.id,
            actor_email=sample_user.email,
            description="Production customer portal",
            environment_name="production",
            app_type="WEB_APP",
            app_metadata={"framework": "Next.js", "custom_tags": ["tier-1"]},
        )

        assert app.id is not None
        assert app.name == "Customer Portal"
        assert app.target_url == "https://portal.example.com/"
        assert app.app_type == "WEB_APP"
        assert app.profiling_status == "UNPROFILED"
        assert app.discovery_ready is False
        assert app.is_archived is False
        assert app.archived_at is None
        assert app.app_metadata == {"framework": "Next.js", "custom_tags": ["tier-1"]}

        # Verify environment created
        env_res = await session.execute(
            select(ApplicationEnvironment).where(ApplicationEnvironment.application_id == app.id)
        )
        environments = env_res.scalars().all()
        assert len(environments) == 1
        assert environments[0].name == "production"
        assert environments[0].base_url == "https://portal.example.com"

        # Verify scope policy bootstrapped with DRAFT, PENDING, permitted_paths=[]
        scope_res = await session.execute(
            select(ApplicationScopePolicy).where(ApplicationScopePolicy.application_id == app.id)
        )
        scope_policy = scope_res.scalars().first()
        assert scope_policy is not None
        assert scope_policy.scope_status == "DRAFT"
        assert scope_policy.authorization_status == "PENDING"
        assert scope_policy.target_domain == "portal.example.com"
        assert scope_policy.permitted_paths == []  # Decoupled; strictly empty!
        assert scope_policy.allow_destructive is False

        # Verify audit log event created
        audit_res = await session.execute(
            select(AuditLog).where(AuditLog.target_id == str(app.id))
        )
        audit_event = audit_res.scalars().first()
        assert audit_event is not None
        assert audit_event.action == "REGISTER_APPLICATION"
        assert audit_event.event_type == "APP_REGISTERED"
        assert audit_event.organization_id == sample_org.id


@pytest.mark.asyncio
async def test_application_service_register_tenant_isolation(sample_org, sample_user):
    """Verify tenant ownership strictly binds to authenticated org context."""
    spoofed_org_id = uuid.uuid4()
    async with TestingSessionLocal() as session:
        # Register application passing sample_org.id
        app = await ApplicationService.register_application(
            db=session,
            name="Tenant Bound App",
            target_url="https://app.example.com",
            org_id=sample_org.id,  # Caller authenticated org
            user_id=sample_user.id,
            actor_email=sample_user.email,
        )
        assert app.organization_id == sample_org.id
        assert app.organization_id != spoofed_org_id

        # Query with spoofed org_id returns None
        retrieved = await ApplicationService.get_application(session, app.id, spoofed_org_id)
        assert retrieved is None

        # Query with authentic org_id returns app
        authentic = await ApplicationService.get_application(session, app.id, sample_org.id)
        assert authentic is not None
        assert authentic.id == app.id


@pytest.mark.asyncio
async def test_application_service_register_rollback_on_failure(sample_org, sample_user):
    """Verify transactional rollback when audit event recording or database operations fail."""
    async with TestingSessionLocal() as session:
        with patch(
            "app.features.security_operations.audit_logs.event_recorder.AuditEventRecorder.record_application_event",
            side_effect=RuntimeError("Audit log storage failure"),
        ):
            with pytest.raises(RuntimeError):
                await ApplicationService.register_application(
                    db=session,
                    name="Failed App",
                    target_url="https://fail.example.com",
                    org_id=sample_org.id,
                    user_id=sample_user.id,
                    actor_email=sample_user.email,
                )

        # Confirm nothing was committed
        res = await session.execute(
            select(Application).where(Application.name == "Failed App")
        )
        assert res.scalars().first() is None


# ==============================================================================
# 5. READINESS EVALUATION TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_readiness_initial_registered_state(sample_org, sample_user):
    """A newly registered app must evaluate to UNPROFILED and discovery_ready=False."""
    async with TestingSessionLocal() as session:
        app = await ApplicationService.register_application(
            db=session,
            name="Unprofiled App",
            target_url="https://test.example.com",
            org_id=sample_org.id,
            user_id=sample_user.id,
            actor_email=sample_user.email,
        )

        is_ready, status, missing = await ApplicationService.get_readiness_status(
            session, app.id, sample_org.id
        )

        assert is_ready is False
        assert status == "UNPROFILED"
        # Missing should report DRAFT scope, non-authorized auth, and empty paths
        assert "Scope policy status is 'DRAFT', must be 'ACTIVE'." in missing
        assert "Testing authorization status is 'PENDING', must be 'AUTHORIZED'." in missing
        assert "At least one permitted path must be explicitly configured." in missing


def test_evaluate_discovery_readiness_missing_scope_policy(sample_org):
    """Missing scope policy must be reported accurately and skip policy-dependent checks."""
    app = Application(
        organization_id=sample_org.id,
        name="App Without Scope",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    is_ready, status, missing = evaluate_discovery_readiness(app, None)
    assert is_ready is False
    assert status == "UNPROFILED"
    assert "Scope policy is missing." in missing
    # Policy-dependent checks must be skipped when policy is None
    assert not any("Testing authorization" in m for m in missing)
    assert not any("permitted path" in m for m in missing)


def test_evaluate_discovery_readiness_draft_scope(sample_org):
    """Scope policy with DRAFT status must be rejected, requiring ACTIVE."""
    app = Application(
        organization_id=sample_org.id,
        name="Draft Scope App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="DRAFT",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert status == "UNPROFILED"
    assert "Scope policy status is 'DRAFT', must be 'ACTIVE'." in missing


def test_evaluate_discovery_readiness_authorized_state(sample_org):
    """Authorization status must be AUTHORIZED, rejecting PENDING and REVOKED."""
    app = Application(
        organization_id=sample_org.id,
        name="Auth Check App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)

    # Test PENDING
    policy_pending = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="PENDING",
        valid_until=future_date,
    )
    is_ready, status, missing = evaluate_discovery_readiness(app, policy_pending)
    assert is_ready is False
    assert "Testing authorization status is 'PENDING', must be 'AUTHORIZED'." in missing

    # Test REVOKED
    policy_revoked = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="REVOKED",
        valid_until=future_date,
    )
    is_ready, status, missing = evaluate_discovery_readiness(app, policy_revoked)
    assert is_ready is False
    assert "Testing authorization status is 'REVOKED', must be 'AUTHORIZED'." in missing

    # Test AUTHORIZED passes
    policy_authorized = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )
    is_ready, status, missing = evaluate_discovery_readiness(app, policy_authorized)
    assert is_ready is True
    assert len(missing) == 0


def test_evaluate_discovery_readiness_active_environment_requirement(sample_org):
    """Requires at least one active environment; empty environments fail while persisted environments succeed."""
    app = Application(
        organization_id=sample_org.id,
        name="Env Check App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    # Case 1: Environments list is empty
    app.environments = []
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert "At least one active environment must be configured." in missing

    # Case 2: Persisted environment present (inherently active in current architecture)
    active_env = ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")
    app.environments = [active_env]
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is True
    assert len(missing) == 0


def test_evaluate_discovery_readiness_validates_target_url_passively(sample_org):
    """Target URL in readiness check must pass PassiveTargetValidator (zero DNS/network)."""
    app = Application(
        organization_id=sample_org.id,
        name="Passive Target Check App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    # Reject loopback IP in target URL
    app.target_url = "http://127.0.0.1:8000"
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert any("Target URL is invalid" in m and "prohibited" in m.lower() for m in missing)

    # Reject cloud metadata IP
    app.target_url = "http://169.254.169.254/latest/meta-data"
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert any("Target URL is invalid" in m and "prohibited" in m.lower() for m in missing)

    # Reject credentials embedded in URL
    app.target_url = "https://user:password@target.example.com"
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert any("Target URL is invalid" in m and "credentials" in m.lower() for m in missing)

    # Reject unsupported scheme
    app.target_url = "ftp://target.example.com/pub"
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert any("Target URL is invalid" in m and "scheme" in m.lower() for m in missing)

    # Accept valid public target URL
    app.target_url = "https://api.example.com"
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is True
    assert len(missing) == 0


def test_evaluate_discovery_readiness_expired_authorization(sample_org):
    """Expired authorization window must be caught for both naive and aware datetimes."""
    app = Application(
        organization_id=sample_org.id,
        name="Expired App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    # Timezone-aware past date
    past_date = datetime.now(timezone.utc) - timedelta(days=2)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=past_date,
    )

    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert status == "UNPROFILED"
    assert "Testing authorization window has expired." in missing

    # Naive past date
    naive_past = datetime.now() - timedelta(days=5)
    policy.valid_until = naive_past
    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert "Testing authorization window has expired." in missing


def test_evaluate_discovery_readiness_no_permitted_paths(sample_org):
    """Empty permitted paths list fails check 6."""
    app = Application(
        organization_id=sample_org.id,
        name="Empty Paths App",
        target_url="https://example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://example.com", env_type="staging")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="example.com",
        base_url="https://example.com",
        permitted_paths=[],  # Empty!
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is False
    assert status == "UNPROFILED"
    assert "At least one permitted path must be explicitly configured." in missing


def test_evaluate_discovery_readiness_all_prerequisites_satisfied(sample_org):
    """When all 6 prerequisites pass, return discovery_ready=True, DISCOVERY_READY."""
    app = Application(
        organization_id=sample_org.id,
        name="Ready App",
        target_url="https://ready.example.com",
        status="ACTIVE",
        is_archived=False,
    )
    app.environments = [ApplicationEnvironment(name="production", base_url="https://ready.example.com", env_type="production")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="ready.example.com",
        base_url="https://ready.example.com",
        permitted_paths=["/api/v1/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    is_ready, status, missing = evaluate_discovery_readiness(app, policy)
    assert is_ready is True
    assert status == "DISCOVERY_READY"
    assert len(missing) == 0


def test_evaluate_discovery_readiness_passive_no_mutations(sample_org):
    """Readiness evaluation does not mutate database or model state."""
    app = Application(
        organization_id=sample_org.id,
        name="Passive App",
        target_url="https://passive.example.com",
        status="ACTIVE",
        is_archived=False,
        profiling_status="UNPROFILED",
        discovery_ready=False,
    )
    app.environments = [ApplicationEnvironment(name="staging", base_url="https://passive.example.com", env_type="staging")]

    future_date = datetime.now(timezone.utc) + timedelta(days=30)
    policy = ApplicationScopePolicy(
        organization_id=sample_org.id,
        application_id=uuid.uuid4(),
        target_domain="passive.example.com",
        base_url="https://passive.example.com",
        permitted_paths=["/api/*"],
        scope_status="ACTIVE",
        authorization_status="AUTHORIZED",
        valid_until=future_date,
    )

    # Calling readiness evaluator
    is_ready, status, _ = evaluate_discovery_readiness(app, policy)
    assert is_ready is True
    assert status == "DISCOVERY_READY"

    # In-memory app attributes were NOT mutated!
    assert app.profiling_status == "UNPROFILED"
    assert app.discovery_ready is False

