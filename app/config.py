"""Application configuration using pydantic-settings."""

import base64
import os
from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # Database
    database_url: str = "sqlite:///./oauth.db"

    # Security
    secret_key: str = "change-this-to-a-secure-random-string-in-production"
    jwt_algorithm: str = "RS256"

    # JWT Keys - can be paths or base64-encoded values (for Railway/cloud deployment)
    jwt_private_key_path: Path = Path("./keys/private.pem")
    jwt_public_key_path: Path = Path("./keys/public.pem")

    # Base64-encoded keys (alternative to file paths, for cloud deployment)
    jwt_private_key_b64: Optional[str] = None
    jwt_public_key_b64: Optional[str] = None

    # Token Lifetimes (in minutes/days)
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    authorization_code_expire_minutes: int = 10

    # Server
    issuer: str = "http://localhost:8000"
    debug: bool = True

    # XAA Configuration
    # Audience value for access tokens issued via XAA token exchange
    xaa_audience: str = "https://api.example.com"

    # Cached key content
    _private_key: Optional[str] = None
    _public_key: Optional[str] = None

    @property
    def private_key(self) -> str:
        """Load and cache the private key.

        Supports:
        1. Base64-encoded key in JWT_PRIVATE_KEY_B64 env var (for cloud deployment)
        2. Key file at jwt_private_key_path
        """
        if self._private_key is None:
            # Try base64-encoded environment variable first (for Railway/cloud)
            if self.jwt_private_key_b64:
                try:
                    self._private_key = base64.b64decode(self.jwt_private_key_b64).decode("utf-8")
                    return self._private_key
                except Exception:
                    pass

            # Fall back to file path
            if self.jwt_private_key_path.exists():
                self._private_key = self.jwt_private_key_path.read_text()
            else:
                raise FileNotFoundError(
                    f"Private key not found at {self.jwt_private_key_path}. "
                    "Generate with: openssl genrsa -out keys/private.pem 2048 "
                    "Or set JWT_PRIVATE_KEY_B64 environment variable with base64-encoded key."
                )
        return self._private_key

    @property
    def public_key(self) -> str:
        """Load and cache the public key.

        Supports:
        1. Base64-encoded key in JWT_PUBLIC_KEY_B64 env var (for cloud deployment)
        2. Key file at jwt_public_key_path
        """
        if self._public_key is None:
            # Try base64-encoded environment variable first (for Railway/cloud)
            if self.jwt_public_key_b64:
                try:
                    self._public_key = base64.b64decode(self.jwt_public_key_b64).decode("utf-8")
                    return self._public_key
                except Exception:
                    pass

            # Fall back to file path
            if self.jwt_public_key_path.exists():
                self._public_key = self.jwt_public_key_path.read_text()
            else:
                raise FileNotFoundError(
                    f"Public key not found at {self.jwt_public_key_path}. "
                    "Generate with: openssl rsa -in keys/private.pem -pubout -out keys/public.pem "
                    "Or set JWT_PUBLIC_KEY_B64 environment variable with base64-encoded key."
                )
        return self._public_key


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
