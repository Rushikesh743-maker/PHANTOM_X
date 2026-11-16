import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, ConfigDict
from shared.enums.common import HttpMethod, EndpointRiskLevel


class SpecificationUploadResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    spec_type: str
    title: Optional[str] = None
    version: Optional[str] = None
    checksum_sha256: str
    endpoints_discovered: int
    endpoints_created: int
    endpoints_updated: int
    created_at: datetime


class SpecificationUrlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: uuid.UUID
    source_url: str
    environment_id: Optional[uuid.UUID] = None
    spec_type: Optional[str] = None


class SpecificationSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    application_id: uuid.UUID
    spec_type: str
    version: Optional[str] = None
    title: Optional[str] = None
    source_url: Optional[str] = None
    checksum_sha256: str
    endpoints_count: int
    created_at: datetime
    updated_at: datetime


class DiscoveryCrawlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    seed_paths: Optional[List[str]] = None
    max_requests: Optional[int] = Field(default=100, ge=1, le=100)
    max_redirects: Optional[int] = Field(default=3, ge=0, le=3)
    timeout_seconds: Optional[float] = Field(default=5.0, ge=1.0, le=5.0)


class DiscoveryCrawlResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    job_id: uuid.UUID
    status: str
    application_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    request_count: int
    discovered_endpoint_count: int
    blocked_request_count: int
    error_count: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    scope_rejections: List[Dict[str, Any]] = Field(default_factory=list)


class EndpointUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_required: Optional[bool] = None
    risk_level: Optional[EndpointRiskLevel] = None
    parameters: Optional[List[Dict[str, Any]]] = None
    response_codes: Optional[List[int]] = None
    raw_metadata: Optional[Dict[str, Any]] = None


class EndpointDecommissionResponse(BaseModel):
    status: str
    id: uuid.UUID
    discovery_status: str
    message: str


class ResourceRelationshipResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    source_resource: str
    target_resource: str
    relationship_type: str
    is_bidirectional: bool
    created_at: datetime
    updated_at: datetime

