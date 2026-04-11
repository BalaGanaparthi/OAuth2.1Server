"""Allowed Domain model for XAA (Cross App Access) configuration."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AllowedDomain(Base):
    """
    Allowed domains for XAA (Cross App Access).

    Only ID-JAG tokens from these configured domains will be accepted.
    The server fetches JWKS from each domain's well-known endpoint to
    validate token signatures.
    """

    __tablename__ = "allowed_domains"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Domain identifier (e.g., "https://auth.example.com")
    # This should match the 'iss' claim in the ID-JAG token
    domain: Mapped[str] = mapped_column(String(512), unique=True, index=True)

    # Display name for the domain
    name: Mapped[str] = mapped_column(String(255))

    # Description of the domain/organization
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # JWKS URI - defaults to {domain}/.well-known/jwks.json
    # Can be overridden if the domain uses a non-standard path
    jwks_uri: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)

    # OpenID Configuration URI - defaults to {domain}/.well-known/openid-configuration
    openid_configuration_uri: Mapped[Optional[str]] = mapped_column(
        String(1024), nullable=True
    )

    # Allowed audiences - comma-separated list of valid 'aud' claims
    # If empty, any audience is accepted
    allowed_audiences: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Whether to require specific claims in the ID-JAG token
    require_sub: Mapped[bool] = mapped_column(Boolean, default=True)
    require_email: Mapped[bool] = mapped_column(Boolean, default=False)

    # Token validity settings
    max_token_age_seconds: Mapped[int] = mapped_column(default=300)  # 5 minutes

    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    # Cache for JWKS - stored as JSON string
    cached_jwks: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    jwks_cached_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def get_jwks_uri(self) -> str:
        """Get the JWKS URI for this domain."""
        if self.jwks_uri:
            return self.jwks_uri
        # Default to standard well-known path
        domain = self.domain.rstrip("/")
        return f"{domain}/.well-known/jwks.json"

    def get_openid_configuration_uri(self) -> str:
        """Get the OpenID Configuration URI for this domain."""
        if self.openid_configuration_uri:
            return self.openid_configuration_uri
        domain = self.domain.rstrip("/")
        return f"{domain}/.well-known/openid-configuration"

    def get_allowed_audiences(self) -> list[str]:
        """Parse allowed audiences from comma-separated string."""
        if not self.allowed_audiences:
            return []
        return [aud.strip() for aud in self.allowed_audiences.split(",") if aud.strip()]

    def is_audience_allowed(self, audience: str | list[str]) -> bool:
        """Check if the given audience is allowed."""
        allowed = self.get_allowed_audiences()
        if not allowed:
            return True  # No restriction if not configured

        if isinstance(audience, str):
            return audience in allowed
        # If audience is a list, check if any match
        return any(aud in allowed for aud in audience)

    def __repr__(self) -> str:
        return f"<AllowedDomain(id={self.id}, domain='{self.domain}', name='{self.name}')>"
