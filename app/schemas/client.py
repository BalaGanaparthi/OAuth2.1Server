"""OAuth Client schemas for client registration and management."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class ClientBase(BaseModel):
    """Base client schema with common fields."""

    name: str = Field(min_length=1, max_length=255)
    description: Optional[str] = None
    redirect_uris: list[str] = Field(min_length=1)
    grant_types: list[str] = Field(
        default=["authorization_code", "refresh_token"],
        description="Allowed grant types",
    )
    scopes: Optional[str] = Field(
        default="",
        description="Space-separated list of allowed scopes",
    )
    is_confidential: bool = Field(
        default=True,
        description="Whether the client can securely store secrets",
    )

    @field_validator("redirect_uris")
    @classmethod
    def validate_redirect_uris(cls, v: list[str]) -> list[str]:
        """Validate redirect URIs."""
        for uri in v:
            # Basic validation - must be valid URI
            if not uri.startswith(("http://", "https://")):
                # Allow localhost for development
                if not uri.startswith("http://localhost"):
                    raise ValueError(
                        f"Redirect URI must use https (or http://localhost): {uri}"
                    )
        return v

    @field_validator("grant_types")
    @classmethod
    def validate_grant_types(cls, v: list[str]) -> list[str]:
        """Validate grant types."""
        allowed = {"authorization_code", "client_credentials", "refresh_token"}
        for gt in v:
            if gt not in allowed:
                raise ValueError(f"Invalid grant type: {gt}")
        return v


class ClientCreate(ClientBase):
    """Schema for creating a new client."""

    pass


class ClientUpdate(BaseModel):
    """Schema for updating a client."""

    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    redirect_uris: Optional[list[str]] = None
    grant_types: Optional[list[str]] = None
    scopes: Optional[str] = None
    is_active: Optional[bool] = None


class ClientResponse(BaseModel):
    """Schema for client responses (without secret)."""

    id: int
    client_id: str
    name: str
    description: Optional[str]
    redirect_uris: list[str]
    grant_types: list[str]
    scopes: str
    is_confidential: bool
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ClientCreateResponse(ClientResponse):
    """Schema for client creation response (includes secret once)."""

    client_secret: str = Field(
        description="Client secret - only shown once at creation time"
    )
