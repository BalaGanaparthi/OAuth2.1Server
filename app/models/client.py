"""OAuth 2.1 Client model."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.token import AuthorizationCode, AccessToken, RefreshToken


class Client(Base):
    """OAuth 2.1 Client (application) registration."""

    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Client credentials
    client_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    client_secret_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Client metadata
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Redirect URIs (stored as JSON array string)
    redirect_uris: Mapped[str] = mapped_column(Text)  # JSON array of URIs

    # Allowed grant types (stored as JSON array string)
    # Options: authorization_code, client_credentials, refresh_token
    grant_types: Mapped[str] = mapped_column(Text)  # JSON array

    # Allowed scopes (stored as space-separated string)
    scopes: Mapped[str] = mapped_column(Text, default="")

    # Client type
    is_confidential: Mapped[bool] = mapped_column(Boolean, default=True)

    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    # Relationships
    authorization_codes: Mapped[list["AuthorizationCode"]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )
    access_tokens: Mapped[list["AccessToken"]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )

    def get_redirect_uris(self) -> list[str]:
        """Parse redirect URIs from JSON string."""
        import json

        return json.loads(self.redirect_uris) if self.redirect_uris else []

    def get_grant_types(self) -> list[str]:
        """Parse grant types from JSON string."""
        import json

        return json.loads(self.grant_types) if self.grant_types else []

    def get_scopes(self) -> list[str]:
        """Parse scopes from space-separated string."""
        return self.scopes.split() if self.scopes else []

    def is_redirect_uri_valid(self, uri: str) -> bool:
        """Check if the given redirect URI is registered."""
        return uri in self.get_redirect_uris()

    def is_grant_type_allowed(self, grant_type: str) -> bool:
        """Check if the given grant type is allowed for this client."""
        return grant_type in self.get_grant_types()

    def is_scope_allowed(self, scope: str) -> bool:
        """Check if the given scope is allowed for this client."""
        allowed = self.get_scopes()
        if not allowed:
            return True  # No restriction if no scopes configured
        return scope in allowed

    def __repr__(self) -> str:
        return f"<Client(id={self.id}, client_id='{self.client_id}', name='{self.name}')>"
