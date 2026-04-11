"""XAA (Cross App Access) service for token exchange."""

import logging
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.allowed_domain import AllowedDomain
from app.models.client import Client
from app.models.user import User
from app.schemas.oauth import TokenResponse
from app.services import jwks_service, token_service
from app.services.jwks_service import JWKSError, TokenValidationError
from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


class XAAError(Exception):
    """Exception raised for XAA-related errors."""

    def __init__(self, error: str, description: str):
        self.error = error
        self.description = description
        super().__init__(description)


# Domain Management


def get_allowed_domain_by_issuer(db: Session, issuer: str) -> Optional[AllowedDomain]:
    """
    Get an allowed domain by its issuer URL.

    Args:
        db: Database session
        issuer: The issuer URL to search for

    Returns:
        The matching AllowedDomain or None
    """
    # Normalize issuer (remove trailing slash)
    normalized_issuer = issuer.rstrip("/")

    # Try exact match first
    domain = db.query(AllowedDomain).filter(
        AllowedDomain.domain == normalized_issuer,
        AllowedDomain.is_active == True,
    ).first()

    if domain:
        return domain

    # Try with trailing slash
    domain = db.query(AllowedDomain).filter(
        AllowedDomain.domain == f"{normalized_issuer}/",
        AllowedDomain.is_active == True,
    ).first()

    return domain


def get_allowed_domain_by_id(db: Session, domain_id: int) -> Optional[AllowedDomain]:
    """Get an allowed domain by its ID."""
    return db.query(AllowedDomain).filter(AllowedDomain.id == domain_id).first()


def list_allowed_domains(
    db: Session, skip: int = 0, limit: int = 100, active_only: bool = True
) -> list[AllowedDomain]:
    """List allowed domains with pagination."""
    query = db.query(AllowedDomain)
    if active_only:
        query = query.filter(AllowedDomain.is_active == True)
    return query.offset(skip).limit(limit).all()


def create_allowed_domain(
    db: Session,
    domain: str,
    name: str,
    description: Optional[str] = None,
    jwks_uri: Optional[str] = None,
    allowed_audiences: Optional[str] = None,
    require_sub: bool = True,
    require_email: bool = False,
    max_token_age_seconds: int = 300,
) -> AllowedDomain:
    """
    Create a new allowed domain.

    Args:
        db: Database session
        domain: The domain URL (issuer)
        name: Display name for the domain
        description: Optional description
        jwks_uri: Optional custom JWKS URI
        allowed_audiences: Optional comma-separated allowed audiences
        require_sub: Whether to require 'sub' claim
        require_email: Whether to require 'email' claim
        max_token_age_seconds: Maximum token age in seconds

    Returns:
        The created AllowedDomain
    """
    allowed_domain = AllowedDomain(
        domain=domain.rstrip("/"),
        name=name,
        description=description,
        jwks_uri=jwks_uri,
        allowed_audiences=allowed_audiences,
        require_sub=require_sub,
        require_email=require_email,
        max_token_age_seconds=max_token_age_seconds,
    )
    db.add(allowed_domain)
    db.commit()
    db.refresh(allowed_domain)
    return allowed_domain


def update_allowed_domain(
    db: Session, domain: AllowedDomain, **kwargs
) -> AllowedDomain:
    """Update an allowed domain."""
    for key, value in kwargs.items():
        if hasattr(domain, key) and value is not None:
            setattr(domain, key, value)
    db.commit()
    db.refresh(domain)
    return domain


def delete_allowed_domain(db: Session, domain: AllowedDomain) -> None:
    """Delete an allowed domain."""
    db.delete(domain)
    db.commit()


# Token Exchange


def extract_issuer_from_token(token: str) -> Optional[str]:
    """
    Extract the issuer from a JWT without validating it.

    Args:
        token: The JWT token

    Returns:
        The issuer claim or None if not found
    """
    from jose import jwt

    try:
        # Decode without verification to get the issuer
        unverified_payload = jwt.get_unverified_claims(token)
        return unverified_payload.get("iss")
    except Exception:
        return None


def validate_id_jag_token(
    db: Session,
    token: str,
    expected_audience: Optional[str] = None,
) -> tuple[dict[str, Any], AllowedDomain]:
    """
    Validate an ID-JAG token from an allowed domain.

    Args:
        db: Database session
        token: The ID-JAG token to validate
        expected_audience: Optional expected audience

    Returns:
        Tuple of (decoded payload, allowed domain)

    Raises:
        XAAError: If validation fails
    """
    # Extract issuer from token
    issuer = extract_issuer_from_token(token)
    if not issuer:
        raise XAAError(
            "invalid_token",
            "Cannot extract issuer from ID-JAG token"
        )

    # Find the allowed domain
    domain = get_allowed_domain_by_issuer(db, issuer)
    if not domain:
        raise XAAError(
            "invalid_token",
            f"Issuer '{issuer}' is not in the list of allowed domains"
        )

    logger.info(f"Validating ID-JAG token from domain: {domain.name} ({domain.domain})")

    # Fetch JWKS for the domain
    try:
        jwks = jwks_service.get_jwks_for_domain_sync(db, domain)
    except JWKSError as e:
        logger.error(f"Failed to fetch JWKS for domain {domain.domain}: {e}")
        raise XAAError(
            "server_error",
            f"Failed to fetch signing keys from issuer: {str(e)}"
        )

    # Validate the token
    try:
        payload = jwks_service.validate_id_jag_token(
            token, jwks, domain, expected_audience
        )
        return payload, domain
    except TokenValidationError as e:
        logger.warning(f"ID-JAG token validation failed: {e}")
        raise XAAError("invalid_token", str(e))


def get_or_create_federated_user(
    db: Session,
    payload: dict[str, Any],
    domain: AllowedDomain,
) -> tuple[User, dict[str, Any]]:
    """
    Get or create a user based on federated identity from ID-JAG token.

    Handles Okta ID-JAG token claims:
    - sub: Okta user ID (e.g., "00uw25t4pqnHgHldK1d7")
    - client_id: Requesting client
    - scope: Requested scopes (string)

    Args:
        db: Database session
        payload: The decoded ID-JAG token payload
        domain: The allowed domain the token came from

    Returns:
        Tuple of (User object, metadata dict with original claims)
    """
    from app.services import user_service
    from app.utils.security import generate_client_secret, hash_password

    # Extract user identifier from token
    sub = payload.get("sub")
    email = payload.get("email")

    # Extract additional Okta claims for metadata
    metadata = {
        "id_jag_sub": sub,
        "id_jag_iss": payload.get("iss"),
        "id_jag_client_id": payload.get("client_id"),
        "id_jag_scope": payload.get("scope"),
        "id_jag_jti": payload.get("jti"),
    }

    # Create a unique username for federated users
    # Format: xaa:{domain_id}:{sub}
    federated_username = f"xaa:{domain.id}:{sub}"

    # Check if user already exists
    user = user_service.get_user_by_username(db, federated_username)
    if user:
        return user, metadata

    # Create new federated user
    # Use email from token if available, otherwise generate placeholder
    user_email = email or f"{sub}@{domain.domain.replace('https://', '').replace('http://', '')}"

    # Generate a random password (federated users don't use passwords)
    random_password = generate_client_secret()

    user = User(
        username=federated_username,
        email=user_email,
        hashed_password=hash_password(random_password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    logger.info(f"Created federated user: {federated_username} from domain {domain.name}")
    return user, metadata


def exchange_id_jag_token(
    db: Session,
    id_jag_token: str,
    client: Client,
    scope: Optional[str] = None,
) -> tuple[Optional[TokenResponse], Optional[str]]:
    """
    Exchange an ID-JAG token for local access tokens (XAA flow).

    This implements the Cross App Access token exchange where:
    1. Client presents an ID-JAG token from another domain
    2. Server validates the token against the allowed domain's JWKS
    3. Server issues local access/refresh tokens

    Supports Okta ID-JAG tokens with claims:
    - sub: Okta user ID
    - client_id: Requesting client
    - scope: Requested scopes (string, e.g., "mcp:read")

    Args:
        db: Database session
        id_jag_token: The ID-JAG token to exchange
        client: The OAuth client making the request
        scope: Optional requested scope (overrides ID-JAG scope if provided)

    Returns:
        Tuple of (TokenResponse, error_message)
    """
    # Validate the ID-JAG token
    try:
        payload, domain = validate_id_jag_token(db, id_jag_token)
    except XAAError as e:
        return None, f"{e.error}: {e.description}"

    # Get or create the federated user
    user, metadata = get_or_create_federated_user(db, payload, domain)

    # Determine scopes - use requested scope or fall back to ID-JAG scope
    if scope:
        scopes = scope.split()
    elif payload.get("scope"):
        # ID-JAG scope is a string (e.g., "mcp:read")
        scopes = payload.get("scope", "").split()
    else:
        scopes = []

    # Validate scopes against client's allowed scopes
    for s in scopes:
        if not client.is_scope_allowed(s):
            return None, f"invalid_scope: Scope '{s}' not allowed for this client"

    # Create XAA access token with proper claim mapping
    # Maps: client_id → cid, sub → uid, aud → XAA_AUDIENCE from config
    jwt_token, access_token = token_service.create_xaa_access_token(
        db=db,
        client=client,
        scopes=scopes,
        user=user,
        id_jag_claims=payload,  # Pass original ID-JAG claims for mapping
    )

    # Create refresh token
    refresh_token = token_service.create_refresh_token(
        db, client, user, scopes, access_token
    )

    logger.info(
        f"XAA token exchange successful: "
        f"user={user.username}, domain={domain.name}, "
        f"id_jag_sub={payload.get('sub')}, id_jag_client_id={payload.get('client_id')}, "
        f"scopes={scopes}, aud={settings.xaa_audience}"
    )

    return TokenResponse(
        access_token=jwt_token,
        expires_in=settings.access_token_expire_minutes * 60,
        refresh_token=refresh_token.token,
        scope=" ".join(scopes) if scopes else None,
    ), None
