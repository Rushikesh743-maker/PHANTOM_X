import uuid
import pytest
import jwt
from datetime import datetime, timezone, timedelta
from httpx import AsyncClient

from app.core.config import settings
from app.models.user import Organization, User
from shared.enums.common import UserRole
from tests.conftest import TestingSessionLocal


@pytest.mark.asyncio
async def test_application_lifecycle(client: AsyncClient):
    # Set up authenticated user and organization
    async with TestingSessionLocal() as db:
        org = Organization(name="Contract Test Org", slug="contract-org")
        db.add(org)
        await db.flush()

        user = User(
            organization_id=org.id,
            email="contract.tester@example.com",
            full_name="Contract Tester",
            role=UserRole.SECURITY_ENGINEER,
            is_active=True,
            hashed_password="fakehashedpassword",
        )
        db.add(user)
        await db.commit()

        token = jwt.encode(
            {
                "sub": str(user.id),
                "email": user.email,
                "org_id": str(org.id),
                "role": user.role.value,
                "exp": datetime.now(timezone.utc) + timedelta(hours=2),
            },
            settings.JWT_SECRET_KEY,
            algorithm=settings.JWT_ALGORITHM,
        )

    headers = {"Authorization": f"Bearer {token}"}

    # 1. Register application target
    create_payload = {
        "name": "Integration Test Target",
        "target_url": "https://integration-target.example.com",
        "description": "Validation target application",
        "environment_name": "staging"
    }
    create_res = await client.post("/api/v1/applications/", json=create_payload, headers=headers)
    assert create_res.status_code == 201
    app_data = create_res.json()
    assert app_data["name"] == "Integration Test Target"
    app_id = app_data["id"]

    # 2. Get application details
    get_res = await client.get(f"/api/v1/applications/{app_id}", headers=headers)
    assert get_res.status_code == 200
    assert get_res.json()["id"] == app_id

    # 3. List applications
    list_res = await client.get("/api/v1/applications/", headers=headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) >= 1


@pytest.mark.asyncio
async def test_safety_policy_endpoint(client: AsyncClient):
    response = await client.get("/api/v1/settings/safety-policy")
    assert response.status_code == 200
    data = response.json()
    assert data["execution_mode"] in ["OBSERVE", "ACTIVE_VERIFY", "ATTACK_SIMULATION"]
    assert "allowed_target_hosts" in data
    assert data["synthetic_data_enforced"] is True

