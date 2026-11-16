import uuid
from typing import Dict, Any, Optional
from sqlalchemy import String, Integer, ForeignKey, JSON, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates
from app.models.base import ModelBase, GUID
from shared.enums.common import SpecType


class ApiSpecification(ModelBase):
    __tablename__ = "api_specifications"
    __table_args__ = (
        Index("ix_api_specs_org", "organization_id"),
        Index("ix_api_specs_app", "application_id"),
        Index("ix_api_specs_checksum", "checksum_sha256"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    application_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False
    )
    spec_type: Mapped[str] = mapped_column(String(50), nullable=False)
    version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    raw_spec: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    source_url: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    checksum_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    endpoints_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Relationships
    organization: Mapped["Organization"] = relationship("Organization")
    application: Mapped["Application"] = relationship("Application", back_populates="specifications")

    # Validators
    @validates("spec_type")
    def validate_spec_type(self, key, value):
        if value is None:
            raise ValueError("spec_type cannot be null")
        val_str = value.value if hasattr(value, "value") else str(value)
        valid_types = {t.value for t in SpecType}
        if val_str not in valid_types:
            raise ValueError(f"Invalid spec_type '{val_str}'. Must be one of {valid_types}")
        return val_str

    @validates("endpoints_count")
    def validate_endpoints_count(self, key, value):
        if value is None:
            return 0
        val = int(value)
        if val < 0:
            raise ValueError(f"endpoints_count must be non-negative, got {value}")
        return val

    @validates("checksum_sha256")
    def validate_checksum(self, key, value):
        if not value or not str(value).strip():
            raise ValueError("checksum_sha256 cannot be empty")
        val = str(value).strip()
        if len(val) > 64:
            raise ValueError(f"checksum_sha256 exceeds 64 characters: {len(val)}")
        return val

    @validates("application")
    def validate_application(self, key, value):
        if value is not None and hasattr(value, "organization_id") and value.organization_id is not None:
            if self.organization_id is not None and self.organization_id != value.organization_id:
                raise ValueError(
                    f"Organization ID mismatch: specification organization ({self.organization_id}) "
                    f"does not match application organization ({value.organization_id})"
                )
            self.organization_id = value.organization_id
        return value

    def validate_ownership(self) -> None:
        """Explicit validation method to enforce ownership consistency across relationships."""
        if self.application and self.organization_id and self.application.organization_id != self.organization_id:
            raise ValueError(
                f"Organization ID mismatch: specification organization ({self.organization_id}) "
                f"does not match application organization ({self.application.organization_id})"
            )
