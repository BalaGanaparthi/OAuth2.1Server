"""XAA (Cross App Access) schemas for allowed domains and token exchange."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator, HttpUrl


class AllowedDomainBase(BaseModel):
    """Base schema for allowed domains."""

    domain: str = Field(
        description="Domain URL (issuer) - must match 'iss' claim in ID-JAG tokens",
        examples=["https://auth.example.com"],
    )
    name: str = Field(
        min_length=1,
        max_length=255,
        description="Display name for the domain",
    )
    description: Optional[str] = Field(
        default=None,
        description="Description of the domain/organization",
    )
    jwks_uri: Optional[str] = Field(
        default=None,
        description="Custom JWKS URI (defaults to {domain}/.well-known/jwks.json)",
    )
    openid_configuration_uri: Optional[str] = Field(
        default=None,
        description="Custom OpenID Configuration URI",
    )
    allowed_audiences: Optional[str] = Field(
        default=None,
        description="Comma-separated list of allowed audience values",
    )
    require_sub: bool = Field(
        default=True,
        description="Whether to require 'sub' claim in ID-JAG tokens",
    )
    require_email: bool = Field(
        default=False,
        description="Whether to require 'email' claim in ID-JAG tokens",
    )
    max_token_age_seconds: int = Field(
        default=300,
        ge=60,
        le=3600,
        description="Maximum age of ID-JAG token in seconds (60-3600)",
    )

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        """Validate and normalize domain URL."""
        if not v.startswith(("http://", "https://")):
            raise ValueError("Domain must start with http:// or https://")
        # Remove trailing slash for consistency
        return v.rstrip("/")


class AllowedDomainCreate(AllowedDomainBase):
    """Schema for creating an allowed domain."""

    pass


class AllowedDomainUpdate(BaseModel):
    """Schema for updating an allowed domain."""

    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    jwks_uri: Optional[str] = None
    openid_configuration_uri: Optional[str] = None
    allowed_audiences: Optional[str] = None
    require_sub: Optional[bool] = None
    require_email: Optional[bool] = None
    max_token_age_seconds: Optional[int] = Field(None, ge=60, le=3600)
    is_active: Optional[bool] = None


class AllowedDomainResponse(AllowedDomainBase):
    """Schema for allowed domain responses."""

    id: int
    is_active: bool
    created_at: datetime
    updated_at: datetime
    jwks_cached_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class AllowedDomainWithStatus(AllowedDomainResponse):
    """Schema for allowed domain with JWKS status."""

    jwks_status: str = Field(description="Status of JWKS cache (cached/expired/none)")
    effective_jwks_uri: str = Field(description="Effective JWKS URI being used")


# XAA Token Exchange Schemas


class XAATokenExchangeRequest(BaseModel):
    """
    Request schema for XAA token exchange.

    This follows a similar pattern to RFC 8693 (Token Exchange) but is
    specifically designed for ID-JAG token exchange.
    """

    grant_type: str = Field(
        default="urn:ietf:params:oauth:grant-type:token-exchange",
        description="Grant type for token exchange",
    )
    subject_token: str = Field(
        description="The ID-JAG token to exchange",
    )
    subject_token_type: str = Field(
        default="urn:ietf:params:oauth:token-type:id_token",
        description="Type of the subject token",
    )
    scope: Optional[str] = Field(
        default=None,
        description="Requested scope for the new token",
    )
    audience: Optional[str] = Field(
        default=None,
        description="Intended audience for the new token",
    )


class XAATokenValidationRequest(BaseModel):
    """Request schema for validating an ID-JAG token without exchange."""

    token: str = Field(description="The ID-JAG token to validate")
    expected_audience: Optional[str] = Field(
        default=None,
        description="Expected audience claim",
    )


class XAATokenValidationResponse(BaseModel):
    """Response schema for ID-JAG token validation."""

    valid: bool
    issuer: Optional[str] = None
    subject: Optional[str] = None
    audience: Optional[str | list[str]] = None
    email: Optional[str] = None
    expires_at: Optional[datetime] = None
    issued_at: Optional[datetime] = None
    domain_name: Optional[str] = Field(
        default=None,
        description="Name of the allowed domain that issued the token",
    )
    error: Optional[str] = None
    error_description: Optional[str] = None


class JWKSRefreshRequest(BaseModel):
    """Request to refresh JWKS cache for a domain."""

    domain_id: int = Field(description="ID of the domain to refresh JWKS for")


class JWKSRefreshResponse(BaseModel):
    """Response for JWKS refresh."""

    success: bool
    message: str
    cached_at: Optional[datetime] = None
