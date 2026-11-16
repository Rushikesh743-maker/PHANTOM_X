import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy import String, Boolean, Float, ForeignKey, JSON, DateTime, Index, UniqueConstraint, Enum as SQLEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates
from app.models.base import ModelBase, GUID
from shared.enums.common import HttpMethod, EndpointRiskLevel, DiscoverySource, DiscoveryStatus


class DiscoveredEndpoint(ModelBase):
    __tablename__ = "discovered_endpoints"
    __table_args__ = (
        UniqueConstraint("application_id", "method", "normalized_path", name="uq_endpoint_app_method_normpath"),
        Index("ix_discovered_endpoints_org", "organization_id"),
        Index("ix_discovered_endpoints_env", "environment_id"),
        Index("ix_discovered_endpoints_norm_path", "normalized_path"),
        Index("ix_discovered_endpoints_status", "discovery_status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    application_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("applications.id", ondelete="CASCADE"), index=True, nullable=False
    )
    environment_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        GUID(), ForeignKey("application_environments.id", ondelete="SET NULL"), nullable=True
    )

    path: Mapped[str] = mapped_column(String(500), index=True, nullable=False)
    normalized_path: Mapped[str] = mapped_column(String(500), nullable=False)
    method: Mapped[HttpMethod] = mapped_column(SQLEnum(HttpMethod), default=HttpMethod.GET, nullable=False)
    auth_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    parameters: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    response_codes: Mapped[List[int]] = mapped_column(JSON, default=list, nullable=False)
    risk_level: Mapped[EndpointRiskLevel] = mapped_column(
        SQLEnum(EndpointRiskLevel), default=EndpointRiskLevel.UNASSESSED, nullable=False
    )
    discovery_source: Mapped[str] = mapped_column(String(50), default="MANUAL", nullable=False)
    discovery_status: Mapped[str] = mapped_column(String(50), default="ACTIVE", nullable=False)
    request_schema: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response_schema: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence_score: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    raw_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    # Relationships
    application: Mapped["Application"] = relationship("Application", back_populates="endpoints")
    organization: Mapped["Organization"] = relationship("Organization")
    environment: Mapped[Optional["ApplicationEnvironment"]] = relationship("ApplicationEnvironment")
    security_tests: Mapped[List["SecurityTest"]] = relationship("SecurityTest", back_populates="endpoint", cascade="all, delete-orphan")

    # Validators
    @validates("confidence_score")
    def validate_confidence_score(self, key, value):
        if value is None:
            return 1.0
        val = float(value)
        if not (0.0 <= val <= 1.0):
            raise ValueError(f"confidence_score must be between 0.0 and 1.0, got {value}")
        return val

    @validates("normalized_path")
    def validate_normalized_path(self, key, value):
        if not value or not str(value).strip():
            raise ValueError("normalized_path cannot be empty")
        val = str(value).strip()
        if len(val) > 500:
            raise ValueError(f"normalized_path exceeds maximum length of 500 characters: {len(val)}")
        return val

    @validates("discovery_source")
    def validate_discovery_source(self, key, value):
        if value is None:
            return "MANUAL"
        val_str = value.value if hasattr(value, "value") else str(value)
        valid_sources = {s.value for s in DiscoverySource}
        if val_str not in valid_sources:
            raise ValueError(f"Invalid discovery_source '{val_str}'. Must be one of {valid_sources}")
        return val_str

    @validates("discovery_status")
    def validate_discovery_status(self, key, value):
        if value is None:
            return "ACTIVE"
        val_str = value.value if hasattr(value, "value") else str(value)
        valid_statuses = {s.value for s in DiscoveryStatus}
        if val_str not in valid_statuses:
            raise ValueError(f"Invalid discovery_status '{val_str}'. Must be one of {valid_statuses}")
        return val_str

    @validates("application")
    def validate_application(self, key, value):
        if value is not None and hasattr(value, "organization_id") and value.organization_id is not None:
            if self.organization_id is not None and self.organization_id != value.organization_id:
                raise ValueError(
                    f"Organization ID mismatch: endpoint organization ({self.organization_id}) "
                    f"does not match application organization ({value.organization_id})"
                )
            self.organization_id = value.organization_id
        return value

    @validates("environment")
    def validate_environment(self, key, value):
        if value is not None and hasattr(value, "application_id") and value.application_id is not None:
            if self.application_id is not None and self.application_id != value.application_id:
                raise ValueError(
                    f"Application ID mismatch: environment belongs to application ({value.application_id}), "
                    f"but endpoint belongs to application ({self.application_id})"
                )
        return value

    def validate_ownership(self) -> None:
        """Explicit validation method to enforce ownership consistency across relationships."""
        if self.application and self.organization_id and self.application.organization_id != self.organization_id:
            raise ValueError(
                f"Organization ID mismatch: endpoint organization ({self.organization_id}) "
                f"does not match application organization ({self.application.organization_id})"
            )
        if self.environment and self.application_id and self.environment.application_id != self.application_id:
            raise ValueError(
                f"Application ID mismatch: environment belongs to application ({self.environment.application_id}), "
                f"but endpoint belongs to application ({self.application_id})"
            )
