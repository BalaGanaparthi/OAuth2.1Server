"""XAA (Cross App Access) service for token exchange."""

import logging
from typing import Any, Optional

from app.storage import AllowedDomain, Client, User, get_storage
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


def get_allowed_domain_by_issuer(issuer: str) -> Optional[AllowedDomain]:
    """
    Get an allowed domain by its issuer URL.

    Args:
        issuer: The issuer URL to search for

    Returns:
        The matching AllowedDomain or None
    """
    storage = get_storage()
    return storage.get_allowed_domain_by_issuer(issuer)


def get_allowed_domain_by_id(domain_id: int) -> Optional[AllowedDomain]:
    """Get an allowed domain by its ID."""
    storage = get_storage()
    return storage.get_allowed_domain_by_id(domain_id)


def list_allowed_domains(
    skip: int = 0, limit: int = 100, active_only: bool = True
) -> list[AllowedDomain]:
    """List allowed domains with pagination."""
    storage = get_storage()
    return storage.list_allowed_domains(skip=skip, limit=limit, active_only=active_only)


def create_allowed_domain(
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
    storage = get_storage()
    return storage.create_allowed_domain(
        domain=domain,
        name=name,
        description=description,
        jwks_uri=jwks_uri,
        allowed_audiences=allowed_audiences,
        require_sub=require_sub,
        require_email=require_email,
        max_token_age_seconds=max_token_age_seconds,
    )


def update_allowed_domain(domain: AllowedDomain, **kwargs) -> AllowedDomain:
    """Update an allowed domain."""
    storage = get_storage()
    for key, value in kwargs.items():
        if hasattr(domain, key) and value is not None:
            setattr(domain, key, value)
    return storage.update_allowed_domain(domain)


def delete_allowed_domain(domain: AllowedDomain) -> None:
    """Delete an allowed domain."""
    storage = get_storage()
    storage.delete_allowed_domain(domain.id)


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
    token: str,
    expected_audience: Optional[str] = None,
) -> tuple[dict[str, Any], AllowedDomain]:
    """
    Validate an ID-JAG token from an allowed domain.

    Args:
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
    domain = get_allowed_domain_by_issuer(issuer)
    if not domain:
        raise XAAError(
            "invalid_token",
            f"Issuer '{issuer}' is not in the list of allowed domains"
        )

    logger.info(f"Validating ID-JAG token from domain: {domain.name} ({domain.domain})")

    # Fetch JWKS for the domain
    try:
        jwks = jwks_service.get_jwks_for_domain_sync(domain)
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
        payload: The decoded ID-JAG token payload
        domain: The allowed domain the token came from

    Returns:
        Tuple of (User object, metadata dict with original claims)
    """
    from app.services import user_service
    from app.utils.security import generate_client_secret, hash_password

    storage = get_storage()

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
    user = user_service.get_user_by_username(federated_username)
    if user:
        return user, metadata

    # Create new federated user
    # Use email from token if available, otherwise generate placeholder
    user_email = email or f"{sub}@{domain.domain.replace('https://', '').replace('http://', '')}"

    # Generate a random password (federated users don't use passwords)
    random_password = generate_client_secret()

    user = storage.create_user(
        username=federated_username,
        email=user_email,
        hashed_password=hash_password(random_password),
    )

    logger.info(f"Created federated user: {federated_username} from domain {domain.name}")
    return user, metadata


def exchange_id_jag_token(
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
        id_jag_token: The ID-JAG token to exchange
        client: The OAuth client making the request
        scope: Optional requested scope (overrides ID-JAG scope if provided)

    Returns:
        Tuple of (TokenResponse, error_message)
    """
    # Validate the ID-JAG token
    try:
        payload, domain = validate_id_jag_token(id_jag_token)
    except XAAError as e:
        return None, f"{e.error}: {e.description}"

    # Get or create the federated user
    user, metadata = get_or_create_federated_user(payload, domain)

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
        client=client,
        scopes=scopes,
        user=user,
        id_jag_claims=payload,  # Pass original ID-JAG claims for mapping
    )

    # Create refresh token
    refresh_token = token_service.create_refresh_token(
        client, user, scopes, access_token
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
