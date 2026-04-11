"""Security utilities for password hashing and token generation."""

import secrets
from datetime import datetime, timedelta, timezone

import bcrypt


def hash_password(password: str) -> str:
    """Hash a password using bcrypt. Truncates to 72 bytes (bcrypt limit)."""
    # bcrypt has a 72-byte limit for passwords
    password_bytes = password.encode('utf-8')[:72]
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password_bytes, salt).decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash. Truncates to 72 bytes (bcrypt limit)."""
    # bcrypt has a 72-byte limit for passwords
    password_bytes = plain_password.encode('utf-8')[:72]
    hashed_bytes = hashed_password.encode('utf-8')
    return bcrypt.checkpw(password_bytes, hashed_bytes)


def generate_client_id() -> str:
    """Generate a secure random client ID."""
    return secrets.token_urlsafe(32)


def generate_client_secret() -> str:
    """Generate a secure random client secret."""
    return secrets.token_urlsafe(48)


def generate_authorization_code() -> str:
    """Generate a secure random authorization code."""
    return secrets.token_urlsafe(64)


def generate_refresh_token() -> str:
    """Generate a secure random refresh token."""
    return secrets.token_urlsafe(64)


def generate_token_id() -> str:
    """Generate a unique token ID (jti) for JWT."""
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    """Generate a CSRF token for forms."""
    return secrets.token_urlsafe(32)


def get_utc_now() -> datetime:
    """Get current UTC datetime with timezone info."""
    return datetime.now(timezone.utc)


def get_expiry_time(minutes: int = 0, days: int = 0) -> datetime:
    """Calculate expiry time from now."""
    return get_utc_now() + timedelta(minutes=minutes, days=days)


def is_expired(expiry_time: datetime) -> bool:
    """Check if a datetime has passed."""
    now = get_utc_now()
    # Handle naive datetime by assuming UTC
    if expiry_time.tzinfo is None:
        expiry_time = expiry_time.replace(tzinfo=timezone.utc)
    return now > expiry_time
