import uuid
import pytest
import jwt
from datetime import datetime, timezone, timedelta
from typing import Dict, Any
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.config import settings
from app.models.user import Organization, User
from app.models.application import Application
from app.models.scope_safety import ApplicationScopePolicy
from app.models.audit import AuditLog
from shared.enums.common import UserRole
from tests.conftest import TestingSessionLocal


def create_token_for_user(user: User) -> str:
    """Generate signed JWT bearer token for the specified user."""
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "org_id": str(user.organization_id),
        "role": user.role.value if hasattr(user.role, "value") else str(user.role),
        "exp": datetime.now(timezone.utc) + timedelta(hours=2),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def auth_header(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def multi_tenant_setup():
    """
    Sets up two distinct organizations with users of various roles:
    Org A: Admin, Security Engineer, Developer, Auditor
    Org B: Admin, Security Engineer
    """
    async with TestingSessionLocal() as db:
        # 1. Organization A (Tenant A)
        org_a = Organization(name="Tenant Alpha Corp", slug="tenant-alpha")
        # 2. Organization B (Tenant B)
        org_b = Organization(name="Tenant Beta Corp", slug="tenant-beta")
        db.add_all([org_a, org_b])
        await db.flush()

        # Users for Org A
        admin_a = User(
            organization_id=org_a.id,
            email="admin.a@alpha.local",
            full_name="Admin Alpha",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        sec_eng_a = User(
            organization_id=org_a.id,
            email="sec.a@alpha.local",
            full_name="SecEng Alpha",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        dev_a = User(
            organization_id=org_a.id,
            email="dev.a@alpha.local",
            full_name="Dev Alpha",
            role=UserRole.DEVELOPER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        auditor_a = User(
            organization_id=org_a.id,
            email="auditor.a@alpha.local",
            full_name="Auditor Alpha",
            role=UserRole.AUDITOR,
            is_active=True,
            hashed_password="fakehashedpassword",
        )

        # Users for Org B
        admin_b = User(
            organization_id=org_b.id,
            email="admin.b@beta.local",
            full_name="Admin Beta",
            role=UserRole.ADMIN,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        sec_eng_b = User(
            organization_id=org_b.id,
            email="sec.b@beta.local",
            full_name="SecEng Beta",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )

        db.add_all([admin_a, sec_eng_a, dev_a, auditor_a, admin_b, sec_eng_b])
        await db.commit()

        # Generate tokens
        token_admin_a = create_token_for_user(admin_a)
        token_sec_a = create_token_for_user(sec_eng_a)
        token_dev_a = create_token_for_user(dev_a)
        token_auditor_a = create_token_for_user(auditor_a)
        token_admin_b = create_token_for_user(admin_b)
        token_sec_b = create_token_for_user(sec_eng_b)

        return {
            "org_a": org_a,
            "org_b": org_b,
            "admin_a": admin_a,
            "sec_eng_a": sec_eng_a,
            "dev_a": dev_a,
            "auditor_a": auditor_a,
            "admin_b": admin_b,
            "sec_eng_b": sec_eng_b,
            "headers_admin_a": auth_header(token_admin_a),
            "headers_sec_a": auth_header(token_sec_a),
            "headers_dev_a": auth_header(token_dev_a),
            "headers_auditor_a": auth_header(token_auditor_a),
            "headers_admin_b": auth_header(token_admin_b),
            "headers_sec_b": auth_header(token_sec_b),
        }


# ==============================================================================
# 1. AUTHENTICATION & REGISTRATION TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_unauthenticated_requests_rejected(client: AsyncClient):
    """Unauthenticated access to any application endpoint is rejected with 401 Unauthorized."""
    fake_id = uuid.uuid4()

    # GET list
    res = await client.get("/api/v1/applications/")
    assert res.status_code == 401

    # POST register
    res = await client.post("/api/v1/applications/", json={"name": "Test", "target_url": "https://example.com"})
    assert res.status_code == 401

    # GET detail
    res = await client.get(f"/api/v1/applications/{fake_id}")
    assert res.status_code == 401

    # PUT update
    res = await client.put(f"/api/v1/applications/{fake_id}", json={"name": "New"})
    assert res.status_code == 401

    # GET readiness
    res = await client.get(f"/api/v1/applications/{fake_id}/readiness")
    assert res.status_code == 401

    # POST archive
    res = await client.post(f"/api/v1/applications/{fake_id}/archive")
    assert res.status_code == 401

    # POST restore
    res = await client.post(f"/api/v1/applications/{fake_id}/restore")
    assert res.status_code == 401

    # DELETE purge
    res = await client.delete(f"/api/v1/admin/applications/{fake_id}/purge")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_authenticated_registration_success(client: AsyncClient, multi_tenant_setup):
    """Authenticated user registers application target with default environment and bootstrapped scope."""
    setup = multi_tenant_setup
    payload = {
        "name": "Production Banking Portal",
        "target_url": "https://banking.example.com",
        "description": "Customer banking web application",
        "environment_name": "production",
        "app_type": "WEB_APP",
        "app_metadata": {
            "framework": "Next.js",
            "tech_stack": ["TypeScript", "Node.js", "PostgreSQL"],
            "business_criticality": "HIGH",
            "custom_tags": ["tier-1", "pci-dss"]
        }
    }

    res = await client.post("/api/v1/applications/", json=payload, headers=setup["headers_sec_a"])
    assert res.status_code == 201
    data = res.json()

    assert data["name"] == "Production Banking Portal"
    assert data["target_url"] == "https://banking.example.com/"
    assert data["organization_id"] == str(setup["org_a"].id)
    assert data["app_type"] == "WEB_APP"
    assert data["profiling_status"] == "UNPROFILED"
    assert data["discovery_ready"] is False
    assert data["is_archived"] is False
    assert data["archived_at"] is None
    assert data["app_metadata"]["framework"] == "Next.js"

    # Verify environment created
    assert len(data["environments"]) == 1
    assert data["environments"][0]["name"] == "production"
    assert data["environments"][0]["base_url"] == "https://banking.example.com"

    # Verify scope policy bootstrapped
    assert data["scope_policy"] is not None
    assert data["scope_policy"]["scope_status"] == "DRAFT"
    assert data["scope_policy"]["authorization_status"] == "PENDING"
    assert data["scope_policy"]["permitted_paths"] == []


@pytest.mark.asyncio
async def test_client_supplied_org_id_cannot_override_tenant(client: AsyncClient, multi_tenant_setup):
    """Client-supplied organization_id is ignored; derived strictly from token context."""
    setup = multi_tenant_setup
    spoofed_org_id = str(setup["org_b"].id)

    payload = {
        "name": "Tenant A Bound App",
        "target_url": "https://tenant-a.example.com",
        "organization_id": spoofed_org_id,  # Malicious attempt to bind to Org B
    }

    # Sent with Org A credentials
    res = await client.post("/api/v1/applications/", json=payload, headers=setup["headers_dev_a"])
    assert res.status_code == 201
    data = res.json()

    # Bound strictly to Org A, NOT spoofed Org B
    assert data["organization_id"] == str(setup["org_a"].id)
    assert data["organization_id"] != spoofed_org_id


# ==============================================================================
# 2. MULTI-TENANT ISOLATION TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_cross_tenant_access_isolation(client: AsyncClient, multi_tenant_setup):
    """Users from Org B cannot list, retrieve, update, archive, or purge Org A's applications."""
    setup = multi_tenant_setup

    # Register app in Org A
    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Org A Confidential", "target_url": "https://alpha-app.example.com"},
        headers=setup["headers_admin_a"],
    )
    assert reg_res.status_code == 201
    app_a_id = reg_res.json()["id"]

    # 1. Org B listing does NOT include Org A's application
    list_b_res = await client.get("/api/v1/applications/", headers=setup["headers_admin_b"])
    assert list_b_res.status_code == 200
    b_app_ids = [item["id"] for item in list_b_res.json()]
    assert app_a_id not in b_app_ids

    # 2. Org B get application returns 404
    get_res = await client.get(f"/api/v1/applications/{app_a_id}", headers=setup["headers_admin_b"])
    assert get_res.status_code == 404

    # 3. Org B update application returns 404
    update_res = await client.put(
        f"/api/v1/applications/{app_a_id}",
        json={"name": "Hijacked Name"},
        headers=setup["headers_admin_b"],
    )
    assert update_res.status_code == 404

    # 4. Org B readiness check returns 404
    readiness_res = await client.get(
        f"/api/v1/applications/{app_a_id}/readiness",
        headers=setup["headers_admin_b"],
    )
    assert readiness_res.status_code == 404

    # 5. Org B archive returns 404
    archive_res = await client.post(
        f"/api/v1/applications/{app_a_id}/archive",
        headers=setup["headers_admin_b"],
    )
    assert archive_res.status_code == 404

    # 6. Org B purge returns 404
    purge_res = await client.delete(
        f"/api/v1/admin/applications/{app_a_id}/purge",
        headers=setup["headers_admin_b"],
    )
    assert purge_res.status_code == 404


# ==============================================================================
# 3. ROLE-BASED ACCESS CONTROL (RBAC) TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_role_based_permissions(client: AsyncClient, multi_tenant_setup):
    """Enforce correct role permissions for ADMIN, SECURITY_ENGINEER, DEVELOPER, and AUDITOR."""
    setup = multi_tenant_setup

    # Register an application using Security Engineer
    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Role Test App", "target_url": "https://role-test.example.com"},
        headers=setup["headers_sec_a"],
    )
    assert reg_res.status_code == 201
    app_id = reg_res.json()["id"]

    # 1. AUDITOR cannot register applications (403 Forbidden)
    auditor_reg = await client.post(
        "/api/v1/applications/",
        json={"name": "Auditor App", "target_url": "https://auditor.example.com"},
        headers=setup["headers_auditor_a"],
    )
    assert auditor_reg.status_code == 403

    # 2. AUDITOR can list and read applications (200 OK)
    auditor_list = await client.get("/api/v1/applications/", headers=setup["headers_auditor_a"])
    assert auditor_list.status_code == 200

    auditor_get = await client.get(f"/api/v1/applications/{app_id}", headers=setup["headers_auditor_a"])
    assert auditor_get.status_code == 200

    auditor_readiness = await client.get(f"/api/v1/applications/{app_id}/readiness", headers=setup["headers_auditor_a"])
    assert auditor_readiness.status_code == 200

    # 3. AUDITOR cannot update applications (403 Forbidden)
    auditor_update = await client.put(
        f"/api/v1/applications/{app_id}",
        json={"name": "Auditor Update Attempt"},
        headers=setup["headers_auditor_a"],
    )
    assert auditor_update.status_code == 403

    # 4. DEVELOPER cannot archive or restore applications (403 Forbidden)
    dev_archive = await client.post(f"/api/v1/applications/{app_id}/archive", headers=setup["headers_dev_a"])
    assert dev_archive.status_code == 403

    dev_restore = await client.post(f"/api/v1/applications/{app_id}/restore", headers=setup["headers_dev_a"])
    assert dev_restore.status_code == 403

    # 5. Non-ADMIN cannot purge (403 Forbidden for Security Engineer, Developer, Auditor)
    sec_purge = await client.delete(f"/api/v1/admin/applications/{app_id}/purge", headers=setup["headers_sec_a"])
    assert sec_purge.status_code == 403

    dev_purge = await client.delete(f"/api/v1/admin/applications/{app_id}/purge", headers=setup["headers_dev_a"])
    assert dev_purge.status_code == 403

    auditor_purge = await client.delete(f"/api/v1/admin/applications/{app_id}/purge", headers=setup["headers_auditor_a"])
    assert auditor_purge.status_code == 403

    # 6. ADMIN can purge
    admin_purge = await client.delete(f"/api/v1/admin/applications/{app_id}/purge", headers=setup["headers_admin_a"])
    assert admin_purge.status_code == 200
    assert admin_purge.json()["purged"] is True


# ==============================================================================
# 4. ARCHIVE, RESTORE & PURGE LIFECYCLE TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_archive_and_restore_lifecycle(client: AsyncClient, multi_tenant_setup):
    """Archive suspends scope; restore clears archived_at but keeps scope SUSPENDED."""
    setup = multi_tenant_setup

    # Register application
    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Lifecycle App", "target_url": "https://lifecycle.example.com"},
        headers=setup["headers_sec_a"],
    )
    app_id = reg_res.json()["id"]

    # 1. Archive application
    archive_res = await client.post(f"/api/v1/applications/{app_id}/archive", headers=setup["headers_sec_a"])
    assert archive_res.status_code == 200
    assert archive_res.json()["is_archived"] is True
    assert archive_res.json()["archived_at"] is not None

    # Check detail shows archived and scope SUSPENDED
    get_res = await client.get(f"/api/v1/applications/{app_id}", headers=setup["headers_sec_a"])
    app_data = get_res.json()
    assert app_data["is_archived"] is True
    assert app_data["discovery_ready"] is False
    assert app_data["scope_policy"]["scope_status"] == "SUSPENDED"

    # 2. Check discovery readiness: archived application cannot be ready
    readiness_res = await client.get(f"/api/v1/applications/{app_id}/readiness", headers=setup["headers_sec_a"])
    assert readiness_res.status_code == 200
    readiness_data = readiness_res.json()
    assert readiness_data["discovery_ready"] is False
    assert any("archived" in m.lower() for m in readiness_data["missing_prerequisites"])

    # 3. Default list excludes archived applications
    list_res = await client.get("/api/v1/applications/", headers=setup["headers_sec_a"])
    ids = [a["id"] for a in list_res.json()]
    assert app_id not in ids

    # List with include_archived=true includes it
    list_archived = await client.get("/api/v1/applications/?include_archived=true", headers=setup["headers_sec_a"])
    archived_ids = [a["id"] for a in list_archived.json()]
    assert app_id in archived_ids

    # 4. Restore application
    restore_res = await client.post(f"/api/v1/applications/{app_id}/restore", headers=setup["headers_sec_a"])
    assert restore_res.status_code == 200
    assert restore_res.json()["is_archived"] is False
    assert restore_res.json()["archived_at"] is None

    # Verify detail shows restored but scope policy remains SUSPENDED
    get_restored = await client.get(f"/api/v1/applications/{app_id}", headers=setup["headers_sec_a"])
    restored_data = get_restored.json()
    assert restored_data["is_archived"] is False
    assert restored_data["discovery_ready"] is False
    assert restored_data["scope_policy"]["scope_status"] == "SUSPENDED"


@pytest.mark.asyncio
async def test_purge_bypass_prevention(client: AsyncClient, multi_tenant_setup):
    """Purge cannot be triggered via ?permanent=true query parameter on DELETE /applications/{id}."""
    setup = multi_tenant_setup

    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Purge Bypass Target", "target_url": "https://bypass.example.com"},
        headers=setup["headers_sec_a"],
    )
    app_id = reg_res.json()["id"]

    # Attempting ?permanent=true on DELETE /applications/{id} must be rejected with 400
    bypass_res = await client.delete(
        f"/api/v1/applications/{app_id}?permanent=true",
        headers=setup["headers_admin_a"],
    )
    assert bypass_res.status_code == 400
    assert "Permanent purge cannot be triggered via query parameter" in bypass_res.json()["detail"]

    # Verify application was NOT deleted
    verify_res = await client.get(f"/api/v1/applications/{app_id}", headers=setup["headers_admin_a"])
    assert verify_res.status_code == 200


# ==============================================================================
# 5. AUDIT EVENT RECORDING TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_audit_events_recorded(client: AsyncClient, multi_tenant_setup):
    """All application lifecycle actions emit structured, immutable audit log events."""
    setup = multi_tenant_setup

    # 1. Register -> APP_REGISTERED
    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Audited Application", "target_url": "https://audited.example.com"},
        headers=setup["headers_sec_a"],
    )
    assert reg_res.status_code == 201
    app_id = reg_res.json()["id"]

    # 2. Update -> APP_UPDATED
    upd_res = await client.put(
        f"/api/v1/applications/{app_id}",
        json={"description": "Updated security description"},
        headers=setup["headers_sec_a"],
    )
    assert upd_res.status_code == 200

    # 3. Archive -> APP_ARCHIVED
    arch_res = await client.post(
        f"/api/v1/applications/{app_id}/archive",
        headers=setup["headers_sec_a"],
    )
    assert arch_res.status_code == 200

    # 4. Restore -> APP_RESTORED
    rest_res = await client.post(
        f"/api/v1/applications/{app_id}/restore",
        headers=setup["headers_sec_a"],
    )
    assert rest_res.status_code == 200

    # 5. Purge -> APP_PURGED
    purge_res = await client.delete(
        f"/api/v1/admin/applications/{app_id}/purge",
        headers=setup["headers_admin_a"],
    )
    assert purge_res.status_code == 200

    # Query audit logs from database
    async with TestingSessionLocal() as session:
        audit_query = (
            select(AuditLog)
            .where(AuditLog.target_id == str(app_id))
            .order_by(AuditLog.sequence_number)
        )
        audit_res = await session.execute(audit_query)
        events = audit_res.scalars().all()

        event_types = [e.event_type for e in events]
        assert "APP_REGISTERED" in event_types
        assert "APP_UPDATED" in event_types
        assert "APP_ARCHIVED" in event_types
        assert "APP_RESTORED" in event_types
        assert "APP_PURGED" in event_types

        # Verify actor tracking
        for e in events:
            assert e.organization_id == setup["org_a"].id
            assert e.actor_email in ["sec.a@alpha.local", "admin.a@alpha.local"]


# ==============================================================================
# 6. INPUT VALIDATION & PASSIVE INVARIANT TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_registration_and_update_validation(client: AsyncClient, multi_tenant_setup):
    """Validation rejects prohibited IP literals, credentials, and preserves server-controlled fields."""
    setup = multi_tenant_setup

    # 1. Reject SSRF loopback IP in registration
    loopback_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Loopback App", "target_url": "http://127.0.0.1:8080"},
        headers=setup["headers_sec_a"],
    )
    assert loopback_res.status_code == 400
    assert "prohibited" in loopback_res.json()["detail"].lower()

    # 2. Reject credentials in app_metadata
    secret_res = await client.post(
        "/api/v1/applications/",
        json={
            "name": "Secret App",
            "target_url": "https://secret.example.com",
            "app_metadata": {"api_key": "123456"}
        },
        headers=setup["headers_sec_a"],
    )
    assert secret_res.status_code == 400
    assert "prohibited sensitive credential pattern" in secret_res.json()["detail"].lower()

    # Register valid application for update testing
    valid_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Valid App", "target_url": "https://valid.example.com"},
        headers=setup["headers_sec_a"],
    )
    assert valid_res.status_code == 201
    app_id = valid_res.json()["id"]

    # 3. Reject invalid target_url on update
    upd_bad_url = await client.put(
        f"/api/v1/applications/{app_id}",
        json={"target_url": "http://169.254.169.254/latest/meta-data"},
        headers=setup["headers_sec_a"],
    )
    assert upd_bad_url.status_code == 400
    assert "prohibited" in upd_bad_url.json()["detail"].lower()

    # 4. Client attempts to mutate server-controlled fields (is_archived, profiling_status, discovery_ready)
    tamper_res = await client.put(
        f"/api/v1/applications/{app_id}",
        json={
            "name": "Updated Name",
            "is_archived": True,
            "profiling_status": "PROFILED",
            "discovery_ready": True
        },
        headers=setup["headers_sec_a"],
    )
    assert tamper_res.status_code == 200
    tamper_data = tamper_res.json()
    assert tamper_data["name"] == "Updated Name"
    # Server-controlled fields were NOT tampered
    assert tamper_data["is_archived"] is False
    assert tamper_data["profiling_status"] == "UNPROFILED"
    assert tamper_data["discovery_ready"] is False


@pytest.mark.asyncio
async def test_list_filters_and_search(client: AsyncClient, multi_tenant_setup):
    """List endpoint supports app_type filter, name search, and pagination."""
    setup = multi_tenant_setup

    # Create distinct apps
    await client.post(
        "/api/v1/applications/",
        json={"name": "Search Alpha Service", "target_url": "https://alpha-svc.example.com", "app_type": "MICROSERVICE"},
        headers=setup["headers_sec_a"],
    )
    await client.post(
        "/api/v1/applications/",
        json={"name": "Search Beta Web App", "target_url": "https://beta-web.example.com", "app_type": "WEB_APP"},
        headers=setup["headers_sec_a"],
    )

    # 1. Filter by app_type=MICROSERVICE
    type_res = await client.get("/api/v1/applications/?app_type=MICROSERVICE", headers=setup["headers_sec_a"])
    assert type_res.status_code == 200
    type_items = type_res.json()
    assert all(item["app_type"] == "MICROSERVICE" for item in type_items)

    # 2. Search query
    search_res = await client.get("/api/v1/applications/?search=Alpha", headers=setup["headers_sec_a"])
    assert search_res.status_code == 200
    search_names = [item["name"] for item in search_res.json()]
    assert any("Alpha" in n for n in search_names)
    assert not any("Beta" in n for n in search_names)

    # 3. Pagination limit
    limit_res = await client.get("/api/v1/applications/?limit=1", headers=setup["headers_sec_a"])
    assert limit_res.status_code == 200
    assert len(limit_res.json()) <= 1


@pytest.mark.asyncio
async def test_delete_alias_archives_application(client: AsyncClient, multi_tenant_setup):
    """DELETE /api/v1/applications/{app_id} functions as soft-archive alias."""
    setup = multi_tenant_setup

    reg_res = await client.post(
        "/api/v1/applications/",
        json={"name": "Delete Alias App", "target_url": "https://delete-alias.example.com"},
        headers=setup["headers_sec_a"],
    )
    app_id = reg_res.json()["id"]

    del_res = await client.delete(f"/api/v1/applications/{app_id}", headers=setup["headers_sec_a"])
    assert del_res.status_code == 200
    assert del_res.json()["is_archived"] is True

    # Confirm it is archived in details
    get_res = await client.get(f"/api/v1/applications/{app_id}", headers=setup["headers_sec_a"])
    assert get_res.json()["is_archived"] is True
    assert get_res.json()["scope_policy"]["scope_status"] == "SUSPENDED"


