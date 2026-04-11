"""OAuth 2.1 Token models (Authorization Code, Access Token, Refresh Token)."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.client import Client
from app.models.user import User


class AuthorizationCode(Base):
    """OAuth 2.1 Authorization Code for the authorization code grant."""

    __tablename__ = "authorization_codes"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # The authorization code itself
    code: Mapped[str] = mapped_column(String(128), unique=True, index=True)

    # Associated client and user
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))

    # Request parameters
    redirect_uri: Mapped[str] = mapped_column(String(2048))
    scopes: Mapped[str] = mapped_column(Text, default="")  # Space-separated
    state: Mapped[str | None] = mapped_column(String(256), nullable=True)

    # PKCE - required in OAuth 2.1
    code_challenge: Mapped[str] = mapped_column(String(128))
    code_challenge_method: Mapped[str] = mapped_column(
        String(10), default="S256"
    )  # Only S256 allowed in OAuth 2.1

    # Lifecycle
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # Relationships
    client: Mapped["Client"] = relationship(back_populates="authorization_codes")
    user: Mapped["User"] = relationship(back_populates="authorization_codes")

    def is_expired(self) -> bool:
        """Check if the authorization code has expired."""
        return datetime.now(self.expires_at.tzinfo) > self.expires_at

    def get_scopes(self) -> list[str]:
        """Parse scopes from space-separated string."""
        return self.scopes.split() if self.scopes else []

    def __repr__(self) -> str:
        return f"<AuthorizationCode(id={self.id}, code='{self.code[:8]}...')>"


class AccessToken(Base):
    """OAuth 2.1 Access Token metadata (JWT payload stored here for revocation)."""

    __tablename__ = "access_tokens"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # JWT ID (jti claim) - the actual token is a JWT
    token_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)

    # Associated client and optional user (client_credentials has no user)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )

    # Token metadata
    scopes: Mapped[str] = mapped_column(Text, default="")  # Space-separated

    # Lifecycle
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # Relationships
    client: Mapped["Client"] = relationship(back_populates="access_tokens")
    user: Mapped["User"] = relationship(back_populates="access_tokens")
    refresh_token: Mapped["RefreshToken"] = relationship(
        back_populates="access_token", uselist=False
    )

    def is_expired(self) -> bool:
        """Check if the access token has expired."""
        return datetime.now(self.expires_at.tzinfo) > self.expires_at

    def is_valid(self) -> bool:
        """Check if the access token is valid (not expired and not revoked)."""
        return not self.revoked and not self.is_expired()

    def get_scopes(self) -> list[str]:
        """Parse scopes from space-separated string."""
        return self.scopes.split() if self.scopes else []

    def __repr__(self) -> str:
        return f"<AccessToken(id={self.id}, token_id='{self.token_id[:8]}...')>"


class RefreshToken(Base):
    """OAuth 2.1 Refresh Token for obtaining new access tokens."""

    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # The refresh token (opaque string)
    token: Mapped[str] = mapped_column(String(128), unique=True, index=True)

    # Associated client and user
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))

    # Associated access token (for token family tracking)
    access_token_id: Mapped[int | None] = mapped_column(
        ForeignKey("access_tokens.id", ondelete="SET NULL"), nullable=True
    )

    # Token metadata
    scopes: Mapped[str] = mapped_column(Text, default="")  # Space-separated

    # Lifecycle
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # Relationships
    client: Mapped["Client"] = relationship(back_populates="refresh_tokens")
    user: Mapped["User"] = relationship(back_populates="refresh_tokens")
    access_token: Mapped["AccessToken"] = relationship(back_populates="refresh_token")

    def is_expired(self) -> bool:
        """Check if the refresh token has expired."""
        return datetime.now(self.expires_at.tzinfo) > self.expires_at

    def is_valid(self) -> bool:
        """Check if the refresh token is valid (not expired and not revoked)."""
        return not self.revoked and not self.is_expired()

    def get_scopes(self) -> list[str]:
        """Parse scopes from space-separated string."""
        return self.scopes.split() if self.scopes else []

    def __repr__(self) -> str:
        return f"<RefreshToken(id={self.id}, token='{self.token[:8]}...')>"
