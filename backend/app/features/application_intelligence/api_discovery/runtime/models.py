import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class DiscoveryJobStatus(str, Enum):
    """Lifecycle status for a controlled runtime discovery job."""
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class DiscoveryJobConfig(BaseModel):
    """Runtime limits and configuration for discovery jobs."""
    max_requests: int = Field(default=50, ge=1, le=500, description="Max total HTTP requests per job")
    max_redirects: int = Field(default=3, ge=0, le=10, description="Max redirect hops followed")
    timeout_seconds: float = Field(default=10.0, ge=0.5, le=60.0, description="Timeout per HTTP request in seconds")
    max_response_bytes: int = Field(default=1_048_576, ge=1024, description="Max response payload bytes read (1 MB)")
    user_agent: str = Field(
        default="PHANTOM-X/1.0 (Security Scanner; Discovery Engine; +https://phantom-x.security)",
        description="Identifiable User-Agent header"
    )
    default_methods: List[str] = Field(
        default_factory=lambda: ["GET", "HEAD", "OPTIONS"],
        description="Safe, non-destructive HTTP methods allowed for runtime discovery"
    )
    allow_internal_targets: bool = Field(
        default=False,
        description="Explicit administrative policy authorization to probe private IP spaces"
    )


class DiscoveryObservation(BaseModel):
    """Observation record representing a single safe HTTP request and response."""
    url: str
    normalized_path: str
    method: str
    status_code: int
    response_headers: Dict[str, str] = Field(default_factory=dict)
    response_size: int = 0
    latency_ms: float = 0.0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScopeRejectionRecord(BaseModel):
    """Audit evidence record of a blocked discovery request."""
    url: str
    method: str
    violation_category: str
    reason: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DiscoveryJobResult(BaseModel):
    """Structured outcome and evidence summary of a runtime discovery job."""
    job_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    application_id: uuid.UUID
    organization_id: uuid.UUID
    environment_id: Optional[uuid.UUID] = None
    status: DiscoveryJobStatus = DiscoveryJobStatus.PENDING
    initiated_by_user_id: Optional[uuid.UUID] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    request_count: int = 0
    successful_response_count: int = 0
    blocked_request_count: int = 0
    error_count: int = 0
    discovered_endpoint_count: int = 0
    scope_rejections: List[ScopeRejectionRecord] = Field(default_factory=list)
    evidence: List[DiscoveryObservation] = Field(default_factory=list)
    error_message: Optional[str] = None

