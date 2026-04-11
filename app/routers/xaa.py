"""XAA (Cross App Access) router for domain management and token exchange."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.oauth import TokenErrorResponse, TokenResponse
from app.schemas.xaa import (
    AllowedDomainCreate,
    AllowedDomainResponse,
    AllowedDomainUpdate,
    AllowedDomainWithStatus,
    JWKSRefreshResponse,
    XAATokenValidationRequest,
    XAATokenValidationResponse,
)
from app.services import jwks_service, oauth_service, xaa_service
from app.services.xaa_service import XAAError

router = APIRouter(tags=["xaa"])


# =============================================================================
# Allowed Domains Management
# =============================================================================


@router.post("/xaa/domains", response_model=AllowedDomainResponse, status_code=201)
async def create_allowed_domain(
    domain_data: AllowedDomainCreate,
    db: Session = Depends(get_db),
):
    """
    Register a new allowed domain for XAA.

    Only ID-JAG tokens from registered domains will be accepted for token exchange.
    The server will fetch JWKS from the domain's well-known endpoint to validate
    token signatures.
    """
    # Check if domain already exists
    existing = xaa_service.get_allowed_domain_by_issuer(db, domain_data.domain)
    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"Domain '{domain_data.domain}' is already registered",
        )

    domain = xaa_service.create_allowed_domain(
        db=db,
        domain=domain_data.domain,
        name=domain_data.name,
        description=domain_data.description,
        jwks_uri=domain_data.jwks_uri,
        allowed_audiences=domain_data.allowed_audiences,
        require_sub=domain_data.require_sub,
        require_email=domain_data.require_email,
        max_token_age_seconds=domain_data.max_token_age_seconds,
    )

    return domain


@router.get("/xaa/domains", response_model=list[AllowedDomainWithStatus])
async def list_allowed_domains(
    skip: int = 0,
    limit: int = 100,
    include_inactive: bool = False,
    db: Session = Depends(get_db),
):
    """
    List all registered allowed domains.

    Returns domain information including JWKS cache status.
    """
    domains = xaa_service.list_allowed_domains(
        db, skip=skip, limit=limit, active_only=not include_inactive
    )

    result = []
    for domain in domains:
        # Determine JWKS status
        if domain.jwks_cached_at:
            cache_age = (datetime.now(timezone.utc) - domain.jwks_cached_at).total_seconds()
            if cache_age < jwks_service.JWKS_CACHE_TTL_SECONDS:
                jwks_status = "cached"
            else:
                jwks_status = "expired"
        else:
            jwks_status = "none"

        result.append(
            AllowedDomainWithStatus(
                id=domain.id,
                domain=domain.domain,
                name=domain.name,
                description=domain.description,
                jwks_uri=domain.jwks_uri,
                openid_configuration_uri=domain.openid_configuration_uri,
                allowed_audiences=domain.allowed_audiences,
                require_sub=domain.require_sub,
                require_email=domain.require_email,
                max_token_age_seconds=domain.max_token_age_seconds,
                is_active=domain.is_active,
                created_at=domain.created_at,
                updated_at=domain.updated_at,
                jwks_cached_at=domain.jwks_cached_at,
                jwks_status=jwks_status,
                effective_jwks_uri=domain.get_jwks_uri(),
            )
        )

    return result


@router.get("/xaa/domains/{domain_id}", response_model=AllowedDomainWithStatus)
async def get_allowed_domain(
    domain_id: int,
    db: Session = Depends(get_db),
):
    """Get a specific allowed domain by ID."""
    domain = xaa_service.get_allowed_domain_by_id(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")

    # Determine JWKS status
    if domain.jwks_cached_at:
        cache_age = (datetime.now(timezone.utc) - domain.jwks_cached_at).total_seconds()
        if cache_age < jwks_service.JWKS_CACHE_TTL_SECONDS:
            jwks_status = "cached"
        else:
            jwks_status = "expired"
    else:
        jwks_status = "none"

    return AllowedDomainWithStatus(
        id=domain.id,
        domain=domain.domain,
        name=domain.name,
        description=domain.description,
        jwks_uri=domain.jwks_uri,
        openid_configuration_uri=domain.openid_configuration_uri,
        allowed_audiences=domain.allowed_audiences,
        require_sub=domain.require_sub,
        require_email=domain.require_email,
        max_token_age_seconds=domain.max_token_age_seconds,
        is_active=domain.is_active,
        created_at=domain.created_at,
        updated_at=domain.updated_at,
        jwks_cached_at=domain.jwks_cached_at,
        jwks_status=jwks_status,
        effective_jwks_uri=domain.get_jwks_uri(),
    )


@router.patch("/xaa/domains/{domain_id}", response_model=AllowedDomainResponse)
async def update_allowed_domain(
    domain_id: int,
    domain_data: AllowedDomainUpdate,
    db: Session = Depends(get_db),
):
    """Update an allowed domain."""
    domain = xaa_service.get_allowed_domain_by_id(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")

    update_data = domain_data.model_dump(exclude_unset=True)
    domain = xaa_service.update_allowed_domain(db, domain, **update_data)

    return domain


@router.delete("/xaa/domains/{domain_id}", status_code=204)
async def delete_allowed_domain(
    domain_id: int,
    db: Session = Depends(get_db),
):
    """Delete an allowed domain."""
    domain = xaa_service.get_allowed_domain_by_id(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")

    xaa_service.delete_allowed_domain(db, domain)
    return None


@router.post("/xaa/domains/{domain_id}/refresh-jwks", response_model=JWKSRefreshResponse)
async def refresh_domain_jwks(
    domain_id: int,
    db: Session = Depends(get_db),
):
    """
    Refresh the JWKS cache for a domain.

    This forces a re-fetch of the JWKS from the domain's well-known endpoint.
    """
    domain = xaa_service.get_allowed_domain_by_id(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")

    # Invalidate current cache
    jwks_service.invalidate_jwks_cache(db, domain)

    # Fetch fresh JWKS
    try:
        jwks = jwks_service.get_jwks_for_domain_sync(db, domain)
        return JWKSRefreshResponse(
            success=True,
            message=f"JWKS refreshed successfully ({len(jwks.get('keys', []))} keys)",
            cached_at=domain.jwks_cached_at,
        )
    except jwks_service.JWKSError as e:
        return JWKSRefreshResponse(
            success=False,
            message=f"Failed to refresh JWKS: {str(e)}",
            cached_at=None,
        )


# =============================================================================
# Token Exchange
# =============================================================================


@router.post("/xaa/token")
async def xaa_token_exchange(
    grant_type: str = Form(default="urn:ietf:params:oauth:grant-type:token-exchange"),
    subject_token: str = Form(...),
    subject_token_type: str = Form(default="urn:ietf:params:oauth:token-type:id_token"),
    scope: Optional[str] = Form(default=None),
    client_id: Optional[str] = Form(default=None),
    client_secret: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """
    XAA Token Exchange endpoint.

    Exchange an ID-JAG token from an allowed domain for local access tokens.

    This implements Cross App Access (XAA) where:
    1. Client presents an ID-JAG token from another domain
    2. Server validates the token signature against the domain's JWKS
    3. Server issues local access and refresh tokens

    The ID-JAG token's issuer must be in the list of allowed domains.
    """
    # Validate grant type
    if grant_type != "urn:ietf:params:oauth:grant-type:token-exchange":
        return TokenErrorResponse(
            error="unsupported_grant_type",
            error_description="Only token-exchange grant type is supported",
        )

    # Validate subject token type
    if subject_token_type not in [
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:jwt",
    ]:
        return TokenErrorResponse(
            error="invalid_request",
            error_description="Invalid subject_token_type",
        )

    # Authenticate client
    if not client_id:
        return TokenErrorResponse(
            error="invalid_client",
            error_description="client_id is required",
        )

    client = oauth_service.get_client_by_client_id(db, client_id)
    if not client:
        return TokenErrorResponse(
            error="invalid_client",
            error_description="Client not found",
        )

    if client.is_confidential:
        if not client_secret:
            return TokenErrorResponse(
                error="invalid_client",
                error_description="Client authentication required",
            )
        client = oauth_service.verify_client_credentials(db, client_id, client_secret)
        if not client:
            return TokenErrorResponse(
                error="invalid_client",
                error_description="Invalid client credentials",
            )

    # Perform token exchange
    response, error = xaa_service.exchange_id_jag_token(
        db=db,
        id_jag_token=subject_token,
        client=client,
        scope=scope,
    )

    if error:
        error_code = error.split(":")[0].strip() if ":" in error else "invalid_request"
        return TokenErrorResponse(
            error=error_code,
            error_description=error,
        )

    return response


@router.post("/xaa/validate", response_model=XAATokenValidationResponse)
async def validate_id_jag_token(
    request: XAATokenValidationRequest,
    db: Session = Depends(get_db),
):
    """
    Validate an ID-JAG token without exchanging it.

    This endpoint allows checking if an ID-JAG token is valid without
    performing a token exchange. Useful for debugging and validation.
    """
    try:
        payload, domain = xaa_service.validate_id_jag_token(
            db=db,
            token=request.token,
            expected_audience=request.expected_audience,
        )

        # Extract timestamps
        exp = payload.get("exp")
        iat = payload.get("iat")

        return XAATokenValidationResponse(
            valid=True,
            issuer=payload.get("iss"),
            subject=payload.get("sub"),
            audience=payload.get("aud"),
            email=payload.get("email"),
            expires_at=datetime.fromtimestamp(exp, tz=timezone.utc) if exp else None,
            issued_at=datetime.fromtimestamp(iat, tz=timezone.utc) if iat else None,
            domain_name=domain.name,
        )

    except XAAError as e:
        return XAATokenValidationResponse(
            valid=False,
            error=e.error,
            error_description=e.description,
        )
