"""Token service for JWT generation and validation."""

from datetime import datetime, timezone
from typing import Any, Optional

from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.client import Client
from app.models.token import AccessToken, RefreshToken
from app.models.user import User
from app.utils.security import (
    generate_refresh_token,
    generate_token_id,
    get_expiry_time,
    get_utc_now,
)

settings = get_settings()


def create_access_token(
    db: Session,
    client: Client,
    scopes: list[str],
    user: Optional[User] = None,
) -> tuple[str, AccessToken]:
    """
    Create a JWT access token.

    Returns tuple of (jwt_string, access_token_record).
    """
    token_id = generate_token_id()
    expires_at = get_expiry_time(minutes=settings.access_token_expire_minutes)

    # JWT payload
    payload = {
        "iss": settings.issuer,
        "sub": str(user.id) if user else client.client_id,
        "aud": client.client_id,
        "exp": int(expires_at.timestamp()),
        "iat": int(get_utc_now().timestamp()),
        "jti": token_id,
        "scope": " ".join(scopes) if scopes else "",
        "client_id": client.client_id,
    }

    if user:
        payload["username"] = user.username

    # Sign with private key
    jwt_token = jwt.encode(
        payload,
        settings.private_key,
        algorithm=settings.jwt_algorithm,
    )

    # Store token metadata for revocation/introspection
    access_token = AccessToken(
        token_id=token_id,
        client_id=client.id,
        user_id=user.id if user else None,
        scopes=" ".join(scopes) if scopes else "",
        expires_at=expires_at,
    )
    db.add(access_token)
    db.commit()
    db.refresh(access_token)

    return jwt_token, access_token


def create_xaa_access_token(
    db: Session,
    client: Client,
    scopes: list[str],
    user: User,
    id_jag_claims: dict[str, Any],
) -> tuple[str, AccessToken]:
    """
    Create a JWT access token for XAA (Cross App Access) token exchange.

    Maps ID-JAG claims to access token claims:
    - client_id from ID-JAG → cid
    - sub from ID-JAG → uid
    - iss from ID-JAG → (logged, not in token)
    - aud → XAA_AUDIENCE from config

    Args:
        db: Database session
        client: OAuth client making the request
        scopes: Granted scopes
        user: Federated user
        id_jag_claims: Claims from the validated ID-JAG token

    Returns:
        Tuple of (jwt_string, access_token_record)
    """
    token_id = generate_token_id()
    expires_at = get_expiry_time(minutes=settings.access_token_expire_minutes)
    now = get_utc_now()

    # Extract ID-JAG claims for mapping
    id_jag_client_id = id_jag_claims.get("client_id", "")
    id_jag_sub = id_jag_claims.get("sub", "")
    id_jag_iss = id_jag_claims.get("iss", "")

    # JWT payload with XAA claim mapping
    payload = {
        # Standard claims
        "iss": settings.issuer,
        "aud": settings.xaa_audience,  # Configured audience from .env
        "exp": int(expires_at.timestamp()),
        "iat": int(now.timestamp()),
        "jti": token_id,

        # XAA-specific claims (matching Okta format)
        "sub": user.email,  # User's email as subject
        "cid": id_jag_client_id,  # client_id from ID-JAG
        "uid": id_jag_sub,  # sub from ID-JAG (Okta user ID)

        # Scope as array (scp) matching Okta format
        "scp": scopes if scopes else [],

        # Additional context
        "auth_time": int(now.timestamp()),
        "id_jag_iss": id_jag_iss,  # Original ID-JAG issuer for audit
    }

    # Sign with private key
    jwt_token = jwt.encode(
        payload,
        settings.private_key,
        algorithm=settings.jwt_algorithm,
    )

    # Store token metadata for revocation/introspection
    access_token = AccessToken(
        token_id=token_id,
        client_id=client.id,
        user_id=user.id,
        scopes=" ".join(scopes) if scopes else "",
        expires_at=expires_at,
    )
    db.add(access_token)
    db.commit()
    db.refresh(access_token)

    return jwt_token, access_token


def create_refresh_token(
    db: Session,
    client: Client,
    user: User,
    scopes: list[str],
    access_token: AccessToken,
) -> RefreshToken:
    """Create a refresh token."""
    token = generate_refresh_token()
    expires_at = get_expiry_time(days=settings.refresh_token_expire_days)

    refresh_token = RefreshToken(
        token=token,
        client_id=client.id,
        user_id=user.id,
        access_token_id=access_token.id,
        scopes=" ".join(scopes) if scopes else "",
        expires_at=expires_at,
    )
    db.add(refresh_token)
    db.commit()
    db.refresh(refresh_token)

    return refresh_token


def verify_access_token(token: str) -> Optional[dict[str, Any]]:
    """
    Verify and decode a JWT access token.

    Returns the decoded payload if valid, None otherwise.
    """
    try:
        payload = jwt.decode(
            token,
            settings.public_key,
            algorithms=[settings.jwt_algorithm],
            options={"verify_aud": False},  # We'll verify audience manually
        )
        return payload
    except JWTError:
        return None


def get_access_token_by_jti(db: Session, jti: str) -> Optional[AccessToken]:
    """Get an access token record by its JWT ID."""
    return db.query(AccessToken).filter(AccessToken.token_id == jti).first()


def get_refresh_token(db: Session, token: str) -> Optional[RefreshToken]:
    """Get a refresh token by its value."""
    return db.query(RefreshToken).filter(RefreshToken.token == token).first()


def revoke_access_token(db: Session, access_token: AccessToken) -> None:
    """Revoke an access token."""
    access_token.revoked = True
    db.commit()


def revoke_refresh_token(db: Session, refresh_token: RefreshToken) -> None:
    """Revoke a refresh token."""
    refresh_token.revoked = True
    db.commit()


def revoke_all_tokens_for_user(db: Session, user_id: int) -> None:
    """Revoke all tokens for a user."""
    db.query(AccessToken).filter(AccessToken.user_id == user_id).update(
        {"revoked": True}
    )
    db.query(RefreshToken).filter(RefreshToken.user_id == user_id).update(
        {"revoked": True}
    )
    db.commit()


def rotate_refresh_token(
    db: Session,
    old_refresh_token: RefreshToken,
    client: Client,
    user: User,
    scopes: list[str],
) -> tuple[str, AccessToken, RefreshToken]:
    """
    Rotate a refresh token (OAuth 2.1 requirement).

    Revokes the old refresh token and creates new access + refresh tokens.
    Returns (jwt_string, new_access_token, new_refresh_token).
    """
    # Revoke old refresh token
    revoke_refresh_token(db, old_refresh_token)

    # Also revoke the associated access token if it exists
    if old_refresh_token.access_token:
        revoke_access_token(db, old_refresh_token.access_token)

    # Create new tokens
    jwt_token, access_token = create_access_token(db, client, scopes, user)
    refresh_token = create_refresh_token(db, client, user, scopes, access_token)

    return jwt_token, access_token, refresh_token


def introspect_token(
    db: Session, token: str, token_type_hint: Optional[str] = None
) -> dict[str, Any]:
    """
    Introspect a token per RFC 7662.

    Returns introspection response dict.
    """
    # Try as access token first (JWT)
    if token_type_hint != "refresh_token":
        payload = verify_access_token(token)
        if payload:
            jti = payload.get("jti")
            access_token = get_access_token_by_jti(db, jti) if jti else None

            # Check if revoked
            if access_token and access_token.revoked:
                return {"active": False}

            # Check expiration
            exp = payload.get("exp", 0)
            if datetime.fromtimestamp(exp, tz=timezone.utc) < get_utc_now():
                return {"active": False}

            return {
                "active": True,
                "scope": payload.get("scope"),
                "client_id": payload.get("client_id"),
                "username": payload.get("username"),
                "token_type": "Bearer",
                "exp": exp,
                "iat": payload.get("iat"),
                "sub": payload.get("sub"),
                "aud": payload.get("aud"),
                "iss": payload.get("iss"),
            }

    # Try as refresh token
    refresh_token = get_refresh_token(db, token)
    if refresh_token and refresh_token.is_valid():
        return {
            "active": True,
            "scope": refresh_token.scopes,
            "client_id": refresh_token.client.client_id,
            "username": refresh_token.user.username if refresh_token.user else None,
            "token_type": "refresh_token",
            "exp": int(refresh_token.expires_at.timestamp()),
            "iat": int(refresh_token.created_at.timestamp()),
            "sub": str(refresh_token.user_id),
        }

    return {"active": False}


def cleanup_expired_tokens(db: Session) -> int:
    """
    Clean up expired tokens from the database.

    Returns the number of tokens deleted.
    """
    now = get_utc_now()
    count = 0

    # Delete expired authorization codes (handled separately)
    # Delete expired access tokens
    result = db.query(AccessToken).filter(AccessToken.expires_at < now).delete()
    count += result

    # Delete expired refresh tokens
    result = db.query(RefreshToken).filter(RefreshToken.expires_at < now).delete()
    count += result

    db.commit()
    return count
