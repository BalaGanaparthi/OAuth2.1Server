"""JWKS (JSON Web Key Set) service for fetching and caching remote keys."""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from jose import jwk, jwt
from jose.exceptions import JWKError, JWTError
from sqlalchemy.orm import Session

from app.models.allowed_domain import AllowedDomain

logger = logging.getLogger(__name__)

# Cache TTL for JWKS (1 hour)
JWKS_CACHE_TTL_SECONDS = 3600

# HTTP timeout for fetching JWKS
HTTP_TIMEOUT_SECONDS = 10


class JWKSError(Exception):
    """Exception raised for JWKS-related errors."""

    pass


class TokenValidationError(Exception):
    """Exception raised for token validation errors."""

    pass


def get_utc_now() -> datetime:
    """Get current UTC datetime with timezone info."""
    return datetime.now(timezone.utc)


async def fetch_jwks(jwks_uri: str) -> dict[str, Any]:
    """
    Fetch JWKS from a remote URI.

    Args:
        jwks_uri: The URI to fetch JWKS from

    Returns:
        The JWKS as a dictionary

    Raises:
        JWKSError: If fetching or parsing fails
    """
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
            response = await client.get(jwks_uri)
            response.raise_for_status()
            return response.json()
    except httpx.HTTPStatusError as e:
        logger.error(f"HTTP error fetching JWKS from {jwks_uri}: {e}")
        raise JWKSError(f"Failed to fetch JWKS: HTTP {e.response.status_code}")
    except httpx.RequestError as e:
        logger.error(f"Request error fetching JWKS from {jwks_uri}: {e}")
        raise JWKSError(f"Failed to fetch JWKS: {str(e)}")
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in JWKS from {jwks_uri}: {e}")
        raise JWKSError("Invalid JWKS format: not valid JSON")


def fetch_jwks_sync(jwks_uri: str) -> dict[str, Any]:
    """
    Synchronously fetch JWKS from a remote URI.

    Args:
        jwks_uri: The URI to fetch JWKS from

    Returns:
        The JWKS as a dictionary

    Raises:
        JWKSError: If fetching or parsing fails
    """
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS) as client:
            response = client.get(jwks_uri)
            response.raise_for_status()
            return response.json()
    except httpx.HTTPStatusError as e:
        logger.error(f"HTTP error fetching JWKS from {jwks_uri}: {e}")
        raise JWKSError(f"Failed to fetch JWKS: HTTP {e.response.status_code}")
    except httpx.RequestError as e:
        logger.error(f"Request error fetching JWKS from {jwks_uri}: {e}")
        raise JWKSError(f"Failed to fetch JWKS: {str(e)}")
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in JWKS from {jwks_uri}: {e}")
        raise JWKSError("Invalid JWKS format: not valid JSON")


async def fetch_openid_configuration(config_uri: str) -> dict[str, Any]:
    """
    Fetch OpenID Configuration from a remote URI.

    Args:
        config_uri: The URI to fetch configuration from

    Returns:
        The OpenID Configuration as a dictionary

    Raises:
        JWKSError: If fetching or parsing fails
    """
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
            response = await client.get(config_uri)
            response.raise_for_status()
            return response.json()
    except (httpx.HTTPStatusError, httpx.RequestError, json.JSONDecodeError) as e:
        logger.error(f"Error fetching OpenID configuration from {config_uri}: {e}")
        raise JWKSError(f"Failed to fetch OpenID configuration: {str(e)}")


def get_cached_jwks(domain: AllowedDomain) -> Optional[dict[str, Any]]:
    """
    Get cached JWKS for a domain if still valid.

    Args:
        domain: The AllowedDomain to get cached JWKS for

    Returns:
        The cached JWKS or None if cache is invalid/expired
    """
    if not domain.cached_jwks or not domain.jwks_cached_at:
        return None

    # Check if cache is expired
    cache_age = (get_utc_now() - domain.jwks_cached_at).total_seconds()
    if cache_age > JWKS_CACHE_TTL_SECONDS:
        return None

    try:
        return json.loads(domain.cached_jwks)
    except json.JSONDecodeError:
        return None


def update_jwks_cache(db: Session, domain: AllowedDomain, jwks: dict[str, Any]) -> None:
    """
    Update the JWKS cache for a domain.

    Args:
        db: Database session
        domain: The AllowedDomain to update cache for
        jwks: The JWKS to cache
    """
    domain.cached_jwks = json.dumps(jwks)
    domain.jwks_cached_at = get_utc_now()
    db.commit()


async def get_jwks_for_domain(db: Session, domain: AllowedDomain) -> dict[str, Any]:
    """
    Get JWKS for a domain, using cache if available.

    Args:
        db: Database session
        domain: The AllowedDomain to get JWKS for

    Returns:
        The JWKS as a dictionary

    Raises:
        JWKSError: If fetching fails
    """
    # Try cache first
    cached = get_cached_jwks(domain)
    if cached:
        logger.debug(f"Using cached JWKS for domain {domain.domain}")
        return cached

    # Fetch fresh JWKS
    logger.info(f"Fetching JWKS for domain {domain.domain}")
    jwks_uri = domain.get_jwks_uri()
    jwks = await fetch_jwks(jwks_uri)

    # Update cache
    update_jwks_cache(db, domain, jwks)

    return jwks


def get_jwks_for_domain_sync(db: Session, domain: AllowedDomain) -> dict[str, Any]:
    """
    Synchronously get JWKS for a domain, using cache if available.

    Args:
        db: Database session
        domain: The AllowedDomain to get JWKS for

    Returns:
        The JWKS as a dictionary

    Raises:
        JWKSError: If fetching fails
    """
    # Try cache first
    cached = get_cached_jwks(domain)
    if cached:
        logger.debug(f"Using cached JWKS for domain {domain.domain}")
        return cached

    # Fetch fresh JWKS
    logger.info(f"Fetching JWKS for domain {domain.domain}")
    jwks_uri = domain.get_jwks_uri()
    jwks = fetch_jwks_sync(jwks_uri)

    # Update cache
    update_jwks_cache(db, domain, jwks)

    return jwks


def find_key_by_kid(jwks: dict[str, Any], kid: str) -> Optional[dict[str, Any]]:
    """
    Find a key in JWKS by its key ID (kid).

    Args:
        jwks: The JWKS to search
        kid: The key ID to find

    Returns:
        The matching key or None if not found
    """
    keys = jwks.get("keys", [])
    for key in keys:
        if key.get("kid") == kid:
            return key
    return None


def get_signing_key(jwks: dict[str, Any], token: str) -> dict[str, Any]:
    """
    Get the signing key for a token from JWKS.

    Args:
        jwks: The JWKS containing potential signing keys
        token: The JWT token to find the key for

    Returns:
        The signing key

    Raises:
        JWKSError: If no suitable key is found
    """
    try:
        # Get the header to find the key ID
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")
        alg = unverified_header.get("alg")

        if not kid:
            # If no kid, try to find a key that matches the algorithm
            keys = jwks.get("keys", [])
            for key in keys:
                if key.get("alg") == alg or (not key.get("alg") and key.get("kty") == "RSA"):
                    return key
            raise JWKSError("No suitable key found in JWKS (no kid in token header)")

        # Find the key by kid
        key = find_key_by_kid(jwks, kid)
        if not key:
            raise JWKSError(f"Key with kid '{kid}' not found in JWKS")

        return key

    except JWTError as e:
        raise JWKSError(f"Failed to parse token header: {str(e)}")


def validate_id_jag_token(
    token: str,
    jwks: dict[str, Any],
    domain: AllowedDomain,
    expected_audience: Optional[str] = None,
) -> dict[str, Any]:
    """
    Validate an ID-JAG token against JWKS from an allowed domain.

    Supports Okta ID-JAG tokens with the following structure:
    - Header: typ="oauth-id-jag+jwt", alg="RS256", kid="..."
    - Payload: iss, sub, aud, iat, exp, jti, client_id, scope

    Args:
        token: The ID-JAG token to validate
        jwks: The JWKS containing the signing keys
        domain: The AllowedDomain configuration
        expected_audience: Optional expected audience claim

    Returns:
        The decoded token payload if valid

    Raises:
        TokenValidationError: If validation fails
    """
    try:
        # Validate token type header (optional - Okta uses "oauth-id-jag+jwt")
        unverified_header = jwt.get_unverified_header(token)
        token_type = unverified_header.get("typ", "")
        if token_type and token_type not in ["JWT", "jwt", "oauth-id-jag+jwt"]:
            logger.warning(f"Unexpected token type: {token_type}")

        # Get the signing key
        signing_key = get_signing_key(jwks, token)

        # Convert JWK to PEM for jose
        key = jwk.construct(signing_key)
        public_key = key.to_pem().decode("utf-8") if hasattr(key, "to_pem") else signing_key

        # Decode and validate the token
        options = {
            "verify_signature": True,
            "verify_exp": True,
            "verify_iat": True,
            "require_exp": True,
            "require_iat": True,
        }

        # If sub is required, add to requirements
        if domain.require_sub:
            options["require_sub"] = True

        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
            options=options,
        )

        # Validate issuer matches domain
        issuer = payload.get("iss")
        if not issuer:
            raise TokenValidationError("Token missing 'iss' claim")

        # Normalize issuers for comparison (remove trailing slashes)
        token_issuer = issuer.rstrip("/")
        domain_issuer = domain.domain.rstrip("/")
        if token_issuer != domain_issuer:
            raise TokenValidationError(
                f"Token issuer '{issuer}' does not match domain '{domain.domain}'"
            )

        # Validate audience if configured
        audience = payload.get("aud")
        if expected_audience:
            if isinstance(audience, list):
                if expected_audience not in audience:
                    raise TokenValidationError(
                        f"Expected audience '{expected_audience}' not in token audiences"
                    )
            elif audience != expected_audience:
                raise TokenValidationError(
                    f"Token audience '{audience}' does not match expected '{expected_audience}'"
                )

        # Validate against domain's allowed audiences
        if audience and not domain.is_audience_allowed(audience):
            raise TokenValidationError(
                f"Token audience '{audience}' not in allowed audiences for domain"
            )

        # Validate token age
        iat = payload.get("iat")
        if iat:
            token_age = get_utc_now().timestamp() - iat
            if token_age > domain.max_token_age_seconds:
                raise TokenValidationError(
                    f"Token too old: {token_age:.0f}s exceeds max age {domain.max_token_age_seconds}s"
                )

        # Validate required claims
        if domain.require_sub and not payload.get("sub"):
            raise TokenValidationError("Token missing required 'sub' claim")

        if domain.require_email and not payload.get("email"):
            raise TokenValidationError("Token missing required 'email' claim")

        # Log successful validation with key claims
        logger.info(
            f"ID-JAG token validated: iss={issuer}, sub={payload.get('sub')}, "
            f"client_id={payload.get('client_id')}, scope={payload.get('scope')}"
        )

        return payload

    except JWKError as e:
        raise TokenValidationError(f"Key error: {str(e)}")
    except JWTError as e:
        raise TokenValidationError(f"Token validation failed: {str(e)}")


def invalidate_jwks_cache(db: Session, domain: AllowedDomain) -> None:
    """
    Invalidate the JWKS cache for a domain.

    Args:
        db: Database session
        domain: The AllowedDomain to invalidate cache for
    """
    domain.cached_jwks = None
    domain.jwks_cached_at = None
    db.commit()
