import uuid
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, field_validator
from app.models.endpoint import DiscoveredEndpoint
from shared.contracts.models import EndpointParameter
from shared.enums.common import (
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
)


class DiscoveredEndpointDraft(BaseModel):
    """Normalized in-memory endpoint representation produced by all specification parsers."""

    method: HttpMethod = HttpMethod.GET
    original_path: str
    normalized_path: str
    parameters: List[EndpointParameter] = Field(default_factory=list)
    request_schema: Dict[str, Any] = Field(default_factory=dict)
    response_schema: Dict[str, Any] = Field(default_factory=dict)
    response_codes: List[int] = Field(default_factory=list)
    auth_required: bool = True
    risk_level: EndpointRiskLevel = EndpointRiskLevel.UNASSESSED
    discovery_source: str = DiscoverySource.MANUAL.value
    confidence_score: float = 1.0
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("confidence_score")
    @classmethod
    def validate_confidence(cls, v: float) -> float:
        if v is None:
            return 1.0
        val = float(v)
        if not (0.0 <= val <= 1.0):
            raise ValueError(f"confidence_score must be between 0.0 and 1.0, got {v}")
        return val

    @field_validator("normalized_path")
    @classmethod
    def validate_normalized_path(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("normalized_path cannot be empty")
        v = v.strip()
        if len(v) > 500:
            raise ValueError(f"normalized_path exceeds maximum length of 500 characters: {len(v)}")
        return v

    @field_validator("original_path")
    @classmethod
    def validate_original_path(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("original_path cannot be empty")
        return v.strip()

    def to_discovered_endpoint(
        self,
        application_id: uuid.UUID,
        organization_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
    ) -> DiscoveredEndpoint:
        """Converts this unified draft representation into a persistent DiscoveredEndpoint model."""
        return DiscoveredEndpoint(
            organization_id=organization_id,
            application_id=application_id,
            environment_id=environment_id,
            path=self.original_path,
            normalized_path=self.normalized_path,
            method=self.method,
            auth_required=self.auth_required,
            parameters=[p.model_dump() if hasattr(p, "model_dump") else p for p in self.parameters],
            response_codes=self.response_codes,
            risk_level=self.risk_level,
            discovery_source=self.discovery_source,
            discovery_status=DiscoveryStatus.ACTIVE.value,
            request_schema=self.request_schema,
            response_schema=self.response_schema,
            confidence_score=self.confidence_score,
            raw_metadata=self.raw_metadata,
        )


class SpecificationParseResult(BaseModel):
    """Aggregate result from parsing a specification or traffic file."""

    spec_type: str
    title: Optional[str] = None
    version: Optional[str] = None
    endpoints: List[DiscoveredEndpointDraft] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)

