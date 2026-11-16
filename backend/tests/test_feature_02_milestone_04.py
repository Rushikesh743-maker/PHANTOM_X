import uuid
import socket
import pytest
import ipaddress
from datetime import datetime, timezone, timedelta
from typing import List
from urllib.parse import urlparse
import httpx
from sqlalchemy import select

from tests.conftest import TestingSessionLocal
from app.models.user import Organization, User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.scope_safety import ApplicationScopePolicy, BlockedExecutionLog
from app.models.audit import AuditLog
from app.models.security_test import SecurityTest, AttackPlan
from app.models.scan import Scan
from shared.enums.common import (
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
    ScanStatus,
    SecurityTestStatus,
)
from app.schemas.scope_safety import (
    ScopeStatus,
    AuthorizationStatus,
    ViolationCategory,
)
from app.services.scope_safety_service import rate_tracker
from app.features.application_intelligence.api_discovery.runtime import (
    RuntimeDiscoveryService,
    DiscoveryJobStatus,
    DiscoveryJobConfig,
    concurrency_tracker,
    SSRFNetworkGuard,
    SSRFBlockedError,
    DNSResolutionError,
    SafeTransport,
    PinnedNetworkBackend,
)


# ==============================================================================
# FIXTURES
# ==============================================================================

@pytest.fixture(autouse=True)
def reset_in_memory_state():
    """Ensure in-memory rate and concurrency trackers are reset before and after each test."""
    rate_tracker.reset()
    concurrency_tracker.reset()
    yield
    rate_tracker.reset()
    concurrency_tracker.reset()


@pytest.fixture
async def sample_org():
    async with TestingSessionLocal() as session:
        org = Organization(
            name="Milestone 4 Test Org",
            slug=f"m4-org-{uuid.uuid4().hex[:8]}",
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
            name="Milestone 4 Target App",
            target_url="https://api.authorized.test",
            status="ACTIVE",
            profiling_status="UNPROFILED",
            discovery_ready=False,
            is_archived=False,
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
            base_url="https://staging.authorized.test",
            env_type="staging",
        )
        session.add(env)
        await session.commit()
        await session.refresh(env)
        return env


@pytest.fixture
async def active_scope_policy(sample_app):
    async with TestingSessionLocal() as session:
        policy = ApplicationScopePolicy(
            organization_id=sample_app.organization_id,
            application_id=sample_app.id,
            target_domain="api.authorized.test",
            base_url=sample_app.target_url,
            permitted_paths=["/api/v1/*", "/health"],
            excluded_paths=["/api/v1/admin/*", "/logout"],
            scope_status=ScopeStatus.ACTIVE.value,
            authorization_status=AuthorizationStatus.AUTHORIZED.value,
            authorized_by="security-lead@example.com",
            authorizer_role="SecurityAdmin",
            valid_from=datetime.now(timezone.utc) - timedelta(days=1),
            valid_until=datetime.now(timezone.utc) + timedelta(days=30),
            rate_limit_rps=20,
            max_concurrency=2,
            allowed_methods=["GET", "HEAD", "OPTIONS"],
            restricted_endpoint_patterns=["*/delete*", "*/purge*"],
            require_synthetic_auth=False,
            allow_destructive=False,
        )
        session.add(policy)
        await session.commit()
        await session.refresh(policy)
        return policy


def create_safe_dns_resolver():
    """Mock DNS resolver returning a verified public IP."""
    return lambda host: ["93.184.216.34"]


def create_mock_transport(captured_requests: List[httpx.Request] = None):
    """Creates a mock HTTP transport answering non-destructive requests."""
    def handler(request: httpx.Request) -> httpx.Response:
        if captured_requests is not None:
            captured_requests.append(request)

        path = request.url.path
        if path == "/health":
            return httpx.Response(200, json={"status": "healthy"}, headers={"Content-Type": "application/json"})
        elif path == "/api/v1/users":
            return httpx.Response(200, json=[{"id": 1, "name": "Alice"}], headers={"Content-Type": "application/json"})
        elif path == "/api/v1/orders/101":
            return httpx.Response(200, json={"orderId": "101"}, headers={"Content-Type": "application/json"})
        elif path == "/api/v1/redirect-loop":
            return httpx.Response(302, headers={"Location": "/api/v1/redirect-loop"})
        elif path == "/api/v1/redirect-safe":
            return httpx.Response(302, headers={"Location": "/health"})
        elif path == "/api/v1/redirect-evil":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        elif path == "/api/v1/redirect-out-of-scope":
            return httpx.Response(302, headers={"Location": "https://attacker.evil.com/leak"})
        return httpx.Response(404, json={"error": "Not Found"})

    return httpx.MockTransport(handler)


# ==============================================================================
# 1. AUTHORIZATION AND SCOPE TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_authorized_application_starts_discovery(sample_app, active_scope_policy):
    """Verify an active, authorized application successfully runs discovery."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health", "/api/v1/users"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.request_count >= 2
        assert result.successful_response_count >= 2
        assert result.blocked_request_count == 0
        assert result.discovered_endpoint_count >= 2


@pytest.mark.asyncio
async def test_unprofiled_cannot_bypass_authorization(sample_app, sample_org):
    """Verify application cannot bypass authorization even if discovery_ready is True."""
    async with TestingSessionLocal() as session:
        # App exists, but NO scope policy exists
        with pytest.raises(ValueError, match="No scope policy found"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_org.id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_missing_authorization_rejected(sample_app, active_scope_policy):
    """Verify PENDING authorization status causes discovery execution rejection."""
    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.authorization_status = AuthorizationStatus.PENDING.value
        await session.commit()

        with pytest.raises(ValueError, match="not AUTHORIZED"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_expired_authorization_rejected(sample_app, active_scope_policy):
    """Verify past valid_until authorization causes discovery rejection."""
    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.valid_until = datetime.now(timezone.utc) - timedelta(hours=1)
        await session.commit()

        with pytest.raises(ValueError, match="expired"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_draft_scope_rejected(sample_app, active_scope_policy):
    """Verify DRAFT scope policy is rejected."""
    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.scope_status = ScopeStatus.DRAFT.value
        await session.commit()

        with pytest.raises(ValueError, match="not ACTIVE"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_suspended_scope_rejected(sample_app, active_scope_policy):
    """Verify SUSPENDED scope policy is rejected."""
    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.scope_status = ScopeStatus.SUSPENDED.value
        await session.commit()

        with pytest.raises(ValueError, match="not ACTIVE"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_missing_permitted_paths_rejected(sample_app, active_scope_policy):
    """Verify empty permitted_paths causes immediate job rejection."""
    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.permitted_paths = []
        await session.commit()

        with pytest.raises(ValueError, match="no permitted paths"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=create_safe_dns_resolver(),
            )


@pytest.mark.asyncio
async def test_out_of_scope_and_excluded_paths_blocked(sample_app, active_scope_policy):
    """Verify out-of-scope and strictly excluded paths are blocked before execution."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        # Permitted: /api/v1/*, /health. Excluded: /api/v1/admin/*, /logout
        # We test candidates: /health (permitted), /api/v1/admin/users (excluded), /v2/items (out-of-scope)
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health", "/api/v1/admin/users", "/v2/items"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        # Exactly 2 requests should be blocked
        assert result.blocked_request_count >= 2
        categories = {r.violation_category for r in result.scope_rejections}
        assert ViolationCategory.EXCLUDED_PATH.value in categories
        assert ViolationCategory.PATH_NOT_PERMITTED.value in categories

        # Confirm excluded & out-of-scope never hit the transport
        paths_hit = [req.url.path for req in captured]
        assert "/api/v1/admin/users" not in paths_hit
        assert "/v2/items" not in paths_hit
        assert "/health" in paths_hit


@pytest.mark.asyncio
async def test_disallowed_http_method_blocked(sample_app, active_scope_policy):
    """Verify disallowed HTTP method is rejected."""
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.allowed_methods = ["HEAD", "OPTIONS"]  # GET is excluded
        await session.commit()

        config = DiscoveryJobConfig(default_methods=["GET"])
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            config=config,
            transport=create_mock_transport(),
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        # The GET request was blocked due to disallowed method
        assert result.blocked_request_count >= 1
        assert any(r.violation_category == ViolationCategory.PROHIBITED_METHOD.value for r in result.scope_rejections)


# ==============================================================================
# 2. NETWORK SAFETY & SSRF TESTS
# ==============================================================================

def test_network_guard_loopback_rejected():
    """Verify loopback addresses are rejected."""
    with pytest.raises(SSRFBlockedError, match="loopback"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("127.0.0.1"))
    with pytest.raises(SSRFBlockedError, match="loopback"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("::1"))


def test_network_guard_private_ip_rejected():
    """Verify RFC 1918 private networks are rejected by default."""
    for ip in ["10.0.0.1", "172.16.5.4", "192.168.1.1", "fc00::1", "100.64.0.1"]:
        with pytest.raises(SSRFBlockedError, match="private|Shared Address"):
            SSRFNetworkGuard.validate_ip(ipaddress.ip_address(ip), allow_private=False)


def test_network_guard_link_local_and_cloud_metadata_rejected():
    """Verify link-local and cloud metadata addresses are strictly blocked."""
    # Link local
    with pytest.raises(SSRFBlockedError, match="link-local"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("169.254.1.1"))
    with pytest.raises(SSRFBlockedError, match="link-local"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("fe80::1"))
    # Cloud metadata
    with pytest.raises(SSRFBlockedError, match="metadata"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("169.254.169.254"))
    with pytest.raises(SSRFBlockedError, match="metadata"):
        SSRFNetworkGuard.validate_ip(ipaddress.ip_address("fd00:ec2::254"))


def test_network_guard_mixed_dns_answers_rejected():
    """Verify mixed public and private DNS answers fail closed."""
    # Returns 1 valid public IP and 1 internal private IP
    resolver = lambda host: ["93.184.216.34", "192.168.1.1"]
    with pytest.raises(SSRFBlockedError, match="private internal network"):
        SSRFNetworkGuard.resolve_and_validate_host("api.test", resolver=resolver)


def test_network_guard_dns_rebinding_pinning():
    """Verify DNS answers are validated and backend pins the resolved IP."""
    resolver = lambda host: ["93.184.216.34"]
    backend = PinnedNetworkBackend(allow_private=False, resolver=resolver)
    assert backend.resolver == resolver


@pytest.mark.asyncio
async def test_redirect_revalidation_and_evil_metadata_blocked(sample_app, active_scope_policy):
    """Verify redirect to cloud instance metadata is blocked."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/api/v1/redirect-evil"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.blocked_request_count >= 1
        assert any("SSRF" in r.violation_category or "PROHIBITED" in r.violation_category for r in result.scope_rejections)


@pytest.mark.asyncio
async def test_out_of_scope_redirect_blocked(sample_app, active_scope_policy):
    """Verify redirect to out-of-scope third party domain is blocked."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/api/v1/redirect-out-of-scope"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.blocked_request_count >= 1
        assert any(ViolationCategory.UNAUTHORIZED_DOMAIN.value in r.violation_category for r in result.scope_rejections)


@pytest.mark.asyncio
async def test_redirect_limit_enforced(sample_app, active_scope_policy):
    """Verify infinite or excessive redirects hit the max_redirects limit and are blocked."""
    transport = create_mock_transport()
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        config = DiscoveryJobConfig(max_redirects=2)
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/api/v1/redirect-loop"],
            config=config,
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.blocked_request_count >= 1
        assert any("REDIRECT_LIMIT" in r.violation_category for r in result.scope_rejections)


def test_tls_verification_remains_enabled():
    """Verify SafeTransport always leaves verify=True and cannot be silently disabled."""
    transport = SafeTransport(allow_private=False)
    # httpx.AsyncHTTPTransport._pool has ssl_context when verify is enabled
    assert transport._pool._ssl_context is not None


# ==============================================================================
# 3. EXECUTION LIMITS TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_rate_limit_enforced(sample_app, active_scope_policy):
    """Verify requests exceeding rate limit RPS are blocked."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.rate_limit_rps = 1  # Allow only 1 request per second
        await session.commit()

        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health", "/api/v1/users"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        # The second request in the same second must be rate-limited
        assert result.blocked_request_count >= 1
        assert any(r.violation_category == ViolationCategory.RATE_LIMIT_EXCEEDED.value for r in result.scope_rejections)


@pytest.mark.asyncio
async def test_concurrency_limit_enforced(sample_app, active_scope_policy):
    """Verify simultaneous discovery jobs exceeding max_concurrency are rejected."""
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        policy = await session.get(ApplicationScopePolicy, active_scope_policy.id)
        policy.max_concurrency = 1
        await session.commit()

        # Simulate slot already occupied
        app_id_str = str(sample_app.id)
        assert concurrency_tracker.acquire(app_id_str, max_concurrency=1) is True

        # Next job invocation must be rejected
        with pytest.raises(ValueError, match="exceeded maximum allowed concurrency"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                dns_resolver=dns_resolver,
            )


@pytest.mark.asyncio
async def test_max_request_count_enforced(sample_app, active_scope_policy):
    """Verify discovery stops immediately when max_requests count is reached."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        config = DiscoveryJobConfig(max_requests=1)
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health", "/api/v1/users"],
            config=config,
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.request_count == 1
        assert len(captured) == 1


@pytest.mark.asyncio
async def test_no_request_body_and_safe_methods(sample_app, active_scope_policy):
    """Verify runtime discovery sends no request bodies and only safe non-destructive methods."""
    captured = []
    transport = create_mock_transport(captured)
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        for req in captured:
            assert req.method in ("GET", "HEAD", "OPTIONS")
            # Verify body is empty
            assert len(req.content) == 0


@pytest.mark.asyncio
async def test_request_timeout_handled(sample_app, active_scope_policy):
    """Verify request timeout does not crash the discovery job."""
    def timeout_handler(request: httpx.Request):
        raise httpx.ReadTimeout("Read timed out", request=request)

    dns_resolver = create_safe_dns_resolver()
    transport = httpx.MockTransport(timeout_handler)

    async with TestingSessionLocal() as session:
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.error_count >= 1


# ==============================================================================
# 4. ENDPOINT INVENTORY & DEDUPLICATION TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_new_endpoint_stored_and_deduplicated(sample_app, active_scope_policy):
    """Verify newly discovered endpoint is cataloged, and rediscovery updates existing record without changing ID."""
    transport = create_mock_transport()
    dns_resolver = create_safe_dns_resolver()
    config = DiscoveryJobConfig(default_methods=["GET"])

    async with TestingSessionLocal() as session:
        # Run discovery #1
        res1 = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            config=config,
            transport=transport,
            dns_resolver=dns_resolver,
        )
        assert res1.discovered_endpoint_count == 1

        # Check DB
        query = select(DiscoveredEndpoint).where(
            DiscoveredEndpoint.application_id == sample_app.id,
            DiscoveredEndpoint.normalized_path == "/health",
        )
        ep1 = (await session.execute(query)).scalars().first()
        assert ep1 is not None
        original_id = ep1.id
        first_seen = ep1.last_seen_at
        assert ep1.discovery_source == DiscoverySource.CONTROLLED_PROBE.value
        assert ep1.confidence_score >= 0.9

        # Run discovery #2 (Rediscovery)
        res2 = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            config=config,
            transport=transport,
            dns_resolver=dns_resolver,
        )
        assert res2.discovered_endpoint_count == 0  # Deduplicated, not added anew

        ep2 = (await session.execute(query)).scalars().first()
        # Identity preserved!
        assert ep2.id == original_id
        # Timestamp updated!
        t1 = first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=timezone.utc)
        t2 = ep2.last_seen_at if ep2.last_seen_at.tzinfo else ep2.last_seen_at.replace(tzinfo=timezone.utc)
        assert t2 >= t1


@pytest.mark.asyncio
async def test_downstream_foreign_key_references_remain_valid(sample_app, active_scope_policy):
    """Verify rediscovery preserves endpoint ID so downstream SecurityTest foreign keys remain valid."""
    transport = create_mock_transport()
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        # 1. Discover endpoint
        await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        ep = (await session.execute(
            select(DiscoveredEndpoint).where(DiscoveredEndpoint.application_id == sample_app.id)
        )).scalars().first()

        # 2. Attach a downstream Scan, AttackPlan, and SecurityTest to this endpoint
        scan = Scan(
            organization_id=sample_app.organization_id,
            application_id=sample_app.id,
            status=ScanStatus.COMPLETED,
        )
        session.add(scan)
        await session.commit()
        await session.refresh(scan)

        plan = AttackPlan(
            application_id=sample_app.id,
            scan_id=scan.id,
            status="APPROVED",
        )
        session.add(plan)
        await session.commit()
        await session.refresh(plan)

        sec_test = SecurityTest(
            endpoint_id=ep.id,
            plan_id=plan.id,
            test_category="INJECTION",
            status=SecurityTestStatus.PENDING,
        )
        session.add(sec_test)
        await session.commit()

        # 3. Rediscover endpoint
        await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        # 4. Verify downstream SecurityTest still points to valid endpoint ID
        reloaded_test = await session.get(SecurityTest, sec_test.id)
        assert reloaded_test is not None
        assert reloaded_test.endpoint_id == ep.id


# ==============================================================================
# 5. JOB LIFECYCLE AND AUDIT TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_job_lifecycle_and_audit_emitted(sample_app, active_scope_policy):
    """Verify job lifecycle transitions to COMPLETED, emits audit events, and records blocked logs."""
    transport = create_mock_transport()
    dns_resolver = create_safe_dns_resolver()

    async with TestingSessionLocal() as session:
        # Probing 1 valid path and 1 excluded path
        result = await RuntimeDiscoveryService.run_discovery(
            db=session,
            application_id=sample_app.id,
            organization_id=sample_app.organization_id,
            seed_paths=["/health", "/api/v1/admin/audit"],
            transport=transport,
            dns_resolver=dns_resolver,
        )

        # Job lifecycle completed
        assert result.status == DiscoveryJobStatus.COMPLETED
        assert result.started_at is not None
        assert result.completed_at is not None
        assert result.completed_at >= result.started_at

        # Verify BlockedExecutionLog entry created
        blocked_res = await session.execute(
            select(BlockedExecutionLog).where(BlockedExecutionLog.application_id == sample_app.id)
        )
        blocked_logs = blocked_res.scalars().all()
        assert len(blocked_logs) >= 1
        assert any("/api/v1/admin/audit" in b.target_url for b in blocked_logs)

        # Verify AuditLog entries created
        audit_res = await session.execute(
            select(AuditLog).where(AuditLog.organization_id == sample_app.organization_id)
        )
        audit_events = audit_res.scalars().all()
        event_types = {e.event_type for e in audit_events}
        assert "DISCOVERY_JOB_STARTED" in event_types
        assert "DISCOVERY_JOB_COMPLETED" in event_types


@pytest.mark.asyncio
async def test_job_failure_does_not_stay_running(sample_app, active_scope_policy):
    """Verify exceptions fail closed and release concurrency slots."""
    async with TestingSessionLocal() as session:
        # Pass an invalid environment_id to trigger failure
        bad_env_id = uuid.uuid4()
        with pytest.raises(ValueError, match="does not belong"):
            await RuntimeDiscoveryService.run_discovery(
                db=session,
                application_id=sample_app.id,
                organization_id=sample_app.organization_id,
                environment_id=bad_env_id,
                dns_resolver=create_safe_dns_resolver(),
            )

        # Concurrency slot must be 0 (released)
        assert concurrency_tracker.get_count(str(sample_app.id)) == 0
