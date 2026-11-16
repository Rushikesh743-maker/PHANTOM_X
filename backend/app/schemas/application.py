import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field, ConfigDict


class ApplicationEnvironmentResponse(BaseModel):
    id: uuid.UUID
    name: str
    base_url: str
    env_type: str

    model_config = ConfigDict(from_attributes=True)


class ScopePolicySummaryResponse(BaseModel):
    scope_status: str
    authorization_status: str
    target_domain: str
    permitted_paths: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class ApplicationRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, description="Application display name")
    target_url: str = Field(..., max_length=500, description="Base target URL for authorized testing")
    description: Optional[str] = Field(None, max_length=1000)
    environment_name: str = Field(default="staging", max_length=50, description="e.g. staging, dev, sandbox, production")
    app_type: str = Field(default="WEB_APP", max_length=50, description="e.g. WEB_APP, REST_API, GRAPHQL_API")
    app_metadata: Optional[Dict[str, Any]] = Field(default=None, description="Non-secret metadata key-values")
    organization_id: Optional[uuid.UUID] = Field(default=None, description="Client-supplied org ID; ignored for multi-tenant safety")
    permitted_paths: Optional[List[str]] = Field(default=None, description="Path patterns permitted for testing")
    excluded_paths: Optional[List[str]] = Field(default=None, description="Path patterns excluded from testing")
    rate_limit_per_second: Optional[int] = Field(default=None, ge=1, le=100, description="Rate limit in requests per second")

    model_config = ConfigDict(from_attributes=True)


class ApplicationUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=100)
    description: Optional[str] = Field(None, max_length=1000)
    target_url: Optional[str] = Field(None, max_length=500)
    app_type: Optional[str] = Field(None, max_length=50)
    app_metadata: Optional[Dict[str, Any]] = None
    risk_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    status: Optional[str] = Field(None, max_length=50)

    model_config = ConfigDict(from_attributes=True)


class ApplicationResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: Optional[str] = None
    target_url: str
    app_type: str = "WEB_APP"
    profiling_status: str = "UNPROFILED"
    discovery_ready: bool = False
    risk_score: float = 0.0
    status: str = "ACTIVE"
    is_archived: bool = False
    archived_at: Optional[datetime] = None
    app_metadata: Dict[str, Any] = Field(default_factory=dict)
    environments: List[ApplicationEnvironmentResponse] = Field(default_factory=list)
    scope_policy: Optional[ScopePolicySummaryResponse] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DiscoveryReadinessResponse(BaseModel):
    application_id: uuid.UUID
    discovery_ready: bool
    profiling_status: str
    missing_prerequisites: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class ApplicationArchiveResponse(BaseModel):
    application_id: uuid.UUID
    is_archived: bool
    archived_at: Optional[datetime] = None
    message: str

    model_config = ConfigDict(from_attributes=True)


class ApplicationPurgeResponse(BaseModel):
    application_id: uuid.UUID
    purged: bool = True
    message: str

    model_config = ConfigDict(from_attributes=True)

