"""OAuth 2.1 core service for authorization and token flows."""

import json
from typing import Optional
from urllib.parse import urlencode

from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.client import Client
from app.models.token import AuthorizationCode
from app.models.user import User
from app.schemas.client import ClientCreate
from app.schemas.oauth import (
    AuthorizationRequest,
    TokenResponse,
)
from app.services import token_service
from app.utils.pkce import verify_code_challenge
from app.utils.security import (
    generate_authorization_code,
    generate_client_id,
    generate_client_secret,
    get_expiry_time,
    hash_password,
    verify_password,
)

settings = get_settings()


# Client Management


def get_client_by_client_id(db: Session, client_id: str) -> Optional[Client]:
    """Get a client by its client_id."""
    return db.query(Client).filter(Client.client_id == client_id).first()


def create_client(db: Session, client_data: ClientCreate) -> tuple[Client, str]:
    """
    Create a new OAuth client.

    Returns tuple of (client, client_secret).
    The secret is only returned once at creation time.
    """
    client_id = generate_client_id()
    client_secret = generate_client_secret()
    secret_hash = hash_password(client_secret) if client_data.is_confidential else None

    client = Client(
        client_id=client_id,
        client_secret_hash=secret_hash,
        name=client_data.name,
        description=client_data.description,
        redirect_uris=json.dumps(client_data.redirect_uris),
        grant_types=json.dumps(client_data.grant_types),
        scopes=client_data.scopes or "",
        is_confidential=client_data.is_confidential,
    )
    db.add(client)
    db.commit()
    db.refresh(client)

    return client, client_secret


def verify_client_credentials(
    db: Session, client_id: str, client_secret: str
) -> Optional[Client]:
    """Verify client credentials and return the client if valid."""
    client = get_client_by_client_id(db, client_id)
    if not client or not client.is_active:
        return None

    if not client.is_confidential:
        # Public clients don't have secrets
        return client

    if not client.client_secret_hash:
        return None

    if not verify_password(client_secret, client.client_secret_hash):
        return None

    return client


def list_clients(db: Session, skip: int = 0, limit: int = 100) -> list[Client]:
    """List all clients with pagination."""
    return db.query(Client).offset(skip).limit(limit).all()


# Authorization Code Flow


def validate_authorization_request(
    db: Session, request: AuthorizationRequest
) -> tuple[Optional[Client], Optional[str]]:
    """
    Validate an authorization request.

    Returns (client, error_message). If error_message is None, request is valid.
    """
    # Get client
    client = get_client_by_client_id(db, request.client_id)
    if not client:
        return None, "invalid_client: Client not found"

    if not client.is_active:
        return None, "invalid_client: Client is inactive"

    # Validate redirect URI
    if not client.is_redirect_uri_valid(request.redirect_uri):
        return None, "invalid_request: Invalid redirect_uri"

    # Validate grant type
    if not client.is_grant_type_allowed("authorization_code"):
        return None, "unauthorized_client: Grant type not allowed"

    # Validate scopes
    if request.scope:
        requested_scopes = request.scope.split()
        for scope in requested_scopes:
            if not client.is_scope_allowed(scope):
                return client, f"invalid_scope: Scope '{scope}' not allowed"

    # OAuth 2.1 requires PKCE with S256
    if request.code_challenge_method.value != "S256":
        return client, "invalid_request: code_challenge_method must be S256"

    return client, None


def create_authorization_code(
    db: Session,
    client: Client,
    user: User,
    redirect_uri: str,
    scopes: str,
    code_challenge: str,
    code_challenge_method: str,
    state: Optional[str] = None,
) -> AuthorizationCode:
    """Create an authorization code."""
    code = generate_authorization_code()
    expires_at = get_expiry_time(minutes=settings.authorization_code_expire_minutes)

    auth_code = AuthorizationCode(
        code=code,
        client_id=client.id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scopes=scopes,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        state=state,
        expires_at=expires_at,
    )
    db.add(auth_code)
    db.commit()
    db.refresh(auth_code)

    return auth_code


def get_authorization_code(db: Session, code: str) -> Optional[AuthorizationCode]:
    """Get an authorization code by its value."""
    return (
        db.query(AuthorizationCode).filter(AuthorizationCode.code == code).first()
    )


def exchange_authorization_code(
    db: Session,
    code: str,
    client_id: str,
    redirect_uri: str,
    code_verifier: str,
) -> tuple[Optional[TokenResponse], Optional[str]]:
    """
    Exchange an authorization code for tokens.

    Returns (token_response, error_message).
    """
    # Get the authorization code
    auth_code = get_authorization_code(db, code)
    if not auth_code:
        return None, "invalid_grant: Authorization code not found"

    # Check if already used
    if auth_code.used:
        # Potential replay attack - revoke all tokens for this code's user
        token_service.revoke_all_tokens_for_user(db, auth_code.user_id)
        return None, "invalid_grant: Authorization code already used"

    # Mark as used immediately to prevent race conditions
    auth_code.used = True
    db.commit()

    # Check expiration
    if auth_code.is_expired():
        return None, "invalid_grant: Authorization code expired"

    # Verify client
    if auth_code.client.client_id != client_id:
        return None, "invalid_grant: Client mismatch"

    # Verify redirect URI
    if auth_code.redirect_uri != redirect_uri:
        return None, "invalid_grant: Redirect URI mismatch"

    # Verify PKCE
    if not verify_code_challenge(
        code_verifier, auth_code.code_challenge, auth_code.code_challenge_method
    ):
        return None, "invalid_grant: Invalid code_verifier"

    # Create tokens
    scopes = auth_code.get_scopes()
    jwt_token, access_token = token_service.create_access_token(
        db, auth_code.client, scopes, auth_code.user
    )
    refresh_token = token_service.create_refresh_token(
        db, auth_code.client, auth_code.user, scopes, access_token
    )

    return TokenResponse(
        access_token=jwt_token,
        expires_in=settings.access_token_expire_minutes * 60,
        refresh_token=refresh_token.token,
        scope=" ".join(scopes) if scopes else None,
    ), None


# Client Credentials Flow


def client_credentials_grant(
    db: Session, client: Client, scope: Optional[str] = None
) -> tuple[Optional[TokenResponse], Optional[str]]:
    """
    Process a client credentials grant.

    Returns (token_response, error_message).
    """
    # Verify grant type is allowed
    if not client.is_grant_type_allowed("client_credentials"):
        return None, "unauthorized_client: Grant type not allowed"

    # Validate scopes
    scopes = scope.split() if scope else []
    for s in scopes:
        if not client.is_scope_allowed(s):
            return None, f"invalid_scope: Scope '{s}' not allowed"

    # Create access token (no refresh token for client credentials)
    jwt_token, _ = token_service.create_access_token(db, client, scopes)

    return TokenResponse(
        access_token=jwt_token,
        expires_in=settings.access_token_expire_minutes * 60,
        scope=" ".join(scopes) if scopes else None,
    ), None


# Refresh Token Flow


def refresh_token_grant(
    db: Session, client: Client, refresh_token_value: str, scope: Optional[str] = None
) -> tuple[Optional[TokenResponse], Optional[str]]:
    """
    Process a refresh token grant.

    Returns (token_response, error_message).
    """
    # Get refresh token
    refresh_token = token_service.get_refresh_token(db, refresh_token_value)
    if not refresh_token:
        return None, "invalid_grant: Refresh token not found"

    # Verify refresh token is valid
    if not refresh_token.is_valid():
        return None, "invalid_grant: Refresh token expired or revoked"

    # Verify client owns this refresh token
    if refresh_token.client.client_id != client.client_id:
        return None, "invalid_grant: Client mismatch"

    # Handle scope downgrade
    original_scopes = refresh_token.get_scopes()
    if scope:
        requested_scopes = scope.split()
        # Requested scopes must be subset of original scopes
        if not all(s in original_scopes for s in requested_scopes):
            return None, "invalid_scope: Cannot request scopes not in original grant"
        scopes = requested_scopes
    else:
        scopes = original_scopes

    # Rotate refresh token (OAuth 2.1 requirement)
    jwt_token, _, new_refresh_token = token_service.rotate_refresh_token(
        db, refresh_token, client, refresh_token.user, scopes
    )

    return TokenResponse(
        access_token=jwt_token,
        expires_in=settings.access_token_expire_minutes * 60,
        refresh_token=new_refresh_token.token,
        scope=" ".join(scopes) if scopes else None,
    ), None


# Token Revocation


def revoke_token(
    db: Session,
    token: str,
    token_type_hint: Optional[str] = None,
    client: Optional[Client] = None,
) -> None:
    """
    Revoke a token per RFC 7009.

    This always succeeds (returns nothing) per the spec.
    """
    # Try as refresh token first
    if token_type_hint != "access_token":
        refresh_token = token_service.get_refresh_token(db, token)
        if refresh_token:
            # Verify client ownership if client provided
            if client and refresh_token.client_id != client.id:
                return  # Silent failure per RFC 7009
            token_service.revoke_refresh_token(db, refresh_token)
            # Also revoke associated access token
            if refresh_token.access_token:
                token_service.revoke_access_token(db, refresh_token.access_token)
            return

    # Try as access token (JWT)
    payload = token_service.verify_access_token(token)
    if payload:
        jti = payload.get("jti")
        if jti:
            access_token = token_service.get_access_token_by_jti(db, jti)
            if access_token:
                # Verify client ownership if client provided
                if client and access_token.client_id != client.id:
                    return  # Silent failure per RFC 7009
                token_service.revoke_access_token(db, access_token)


# Helper for building redirect URLs


def build_authorization_response_url(
    redirect_uri: str, code: str, state: Optional[str] = None
) -> str:
    """Build the authorization response redirect URL."""
    params = {"code": code}
    if state:
        params["state"] = state
    return f"{redirect_uri}?{urlencode(params)}"


def build_authorization_error_url(
    redirect_uri: str,
    error: str,
    error_description: Optional[str] = None,
    state: Optional[str] = None,
) -> str:
    """Build the authorization error redirect URL."""
    params = {"error": error}
    if error_description:
        params["error_description"] = error_description
    if state:
        params["state"] = state
    return f"{redirect_uri}?{urlencode(params)}"
