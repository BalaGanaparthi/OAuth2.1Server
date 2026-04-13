"""OAuth 2.1 endpoints router."""

from typing import Optional

from fastapi import APIRouter, Cookie, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates

from app.config import get_settings
from app.routers.auth import CSRF_COOKIE, SESSION_COOKIE, get_current_user
from app.schemas.oauth import (
    CodeChallengeMethod,
    GrantType,
    IntrospectionResponse,
    JWKSResponse,
    ResponseType,
    ServerMetadata,
    TokenErrorResponse,
    TokenResponse,
)
from app.services import oauth_service, token_service
from app.utils.security import generate_csrf_token

router = APIRouter(tags=["oauth"])
templates = Jinja2Templates(directory="app/templates")
settings = get_settings()
http_basic = HTTPBasic(auto_error=False)


def parse_client_credentials(
    authorization: Optional[HTTPBasicCredentials] = Depends(http_basic),
    client_id: Optional[str] = Form(default=None),
    client_secret: Optional[str] = Form(default=None),
) -> tuple[Optional[str], Optional[str]]:
    """Parse client credentials from either Basic auth or form body."""
    if authorization:
        return authorization.username, authorization.password
    return client_id, client_secret


# Authorization Endpoint


@router.get("/authorize", response_class=HTMLResponse)
async def authorize(
    request: Request,
    response_type: ResponseType,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: CodeChallengeMethod = CodeChallengeMethod.S256,
    scope: Optional[str] = None,
    state: Optional[str] = None,
    session: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE),
):
    """
    OAuth 2.1 Authorization Endpoint.

    Handles the authorization request and returns an authorization code.
    """
    from app.schemas.oauth import AuthorizationRequest

    # Build authorization request
    try:
        auth_request = AuthorizationRequest(
            response_type=response_type,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )
    except ValueError as e:
        # Invalid request - show error page (can't redirect to unknown URI)
        return templates.TemplateResponse(
            "error.html",
            {
                "request": request,
                "error": "invalid_request",
                "error_description": str(e),
            },
            status_code=400,
        )

    # Validate authorization request
    client, error = oauth_service.validate_authorization_request(auth_request)
    if error:
        if client:
            # Can redirect error back to client
            error_url = oauth_service.build_authorization_error_url(
                redirect_uri, error.split(":")[0], error, state
            )
            return RedirectResponse(error_url, status_code=303)
        else:
            # Can't trust redirect_uri
            return templates.TemplateResponse(
                "error.html",
                {
                    "request": request,
                    "error": "invalid_client",
                    "error_description": error,
                },
                status_code=400,
            )

    # Check if user is logged in
    current_user = get_current_user(session)
    if not current_user:
        # Redirect to login, then back here
        login_url = f"/auth/login?next={request.url}"
        return RedirectResponse(login_url, status_code=303)

    # Show consent page
    csrf_token = generate_csrf_token()
    response = templates.TemplateResponse(
        "consent.html",
        {
            "request": request,
            "client": client,
            "scopes": scope.split() if scope else [],
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method.value,
            "csrf_token": csrf_token,
        },
    )
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=True, samesite="strict")
    return response


@router.post("/authorize")
async def authorize_consent(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: Optional[str] = Form(default=None),
    state: Optional[str] = Form(default=None),
    code_challenge: str = Form(...),
    code_challenge_method: str = Form(default="S256"),
    consent: str = Form(...),  # "approve" or "deny"
    csrf_token: str = Form(...),
    stored_csrf: Optional[str] = Cookie(default=None, alias=CSRF_COOKIE),
    session: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE),
):
    """Process authorization consent form."""
    # Verify CSRF
    if not stored_csrf or csrf_token != stored_csrf:
        raise HTTPException(status_code=403, detail="Invalid CSRF token")

    # Get current user
    current_user = get_current_user(session)
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    # Get client
    client = oauth_service.get_client_by_client_id(client_id)
    if not client:
        raise HTTPException(status_code=400, detail="Invalid client")

    # Handle denial
    if consent != "approve":
        error_url = oauth_service.build_authorization_error_url(
            redirect_uri, "access_denied", "User denied the request", state
        )
        return RedirectResponse(error_url, status_code=303)

    # Create authorization code
    auth_code = oauth_service.create_authorization_code_record(
        client=client,
        user=current_user,
        redirect_uri=redirect_uri,
        scopes=scope or "",
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        state=state,
    )

    # Redirect back to client with code
    success_url = oauth_service.build_authorization_response_url(
        redirect_uri, auth_code.code, state
    )
    response = RedirectResponse(success_url, status_code=303)
    response.delete_cookie(CSRF_COOKIE)
    return response


# Token Endpoint


@router.post("/token")
async def token(
    grant_type: GrantType = Form(...),
    code: Optional[str] = Form(default=None),
    redirect_uri: Optional[str] = Form(default=None),
    code_verifier: Optional[str] = Form(default=None),
    refresh_token: Optional[str] = Form(default=None),
    scope: Optional[str] = Form(default=None),
    credentials: tuple[Optional[str], Optional[str]] = Depends(parse_client_credentials),
):
    """
    OAuth 2.1 Token Endpoint.

    Supports authorization_code, client_credentials, and refresh_token grants.
    """
    client_id, client_secret = credentials

    # Authorization Code Grant
    if grant_type == GrantType.AUTHORIZATION_CODE:
        if not all([code, redirect_uri, code_verifier, client_id]):
            return TokenErrorResponse(
                error="invalid_request",
                error_description="Missing required parameters",
            )

        # Verify client (optional for public clients)
        auth_code = oauth_service.get_authorization_code(code)
        if not auth_code:
            return TokenErrorResponse(
                error="invalid_grant",
                error_description="Authorization code not found",
            )

        from app.storage import get_storage
        storage = get_storage()
        client = storage.get_client_by_id(auth_code.client_id)

        if client and client.is_confidential:
            if not client_secret:
                return TokenErrorResponse(
                    error="invalid_client",
                    error_description="Client authentication required",
                )
            verified_client = oauth_service.verify_client_credentials(
                client_id, client_secret
            )
            if not verified_client:
                return TokenErrorResponse(
                    error="invalid_client",
                    error_description="Invalid client credentials",
                )

        response, error = oauth_service.exchange_authorization_code(
            code, client_id, redirect_uri, code_verifier
        )
        if error:
            return TokenErrorResponse(
                error=error.split(":")[0].strip(),
                error_description=error,
            )
        return response

    # Client Credentials Grant
    elif grant_type == GrantType.CLIENT_CREDENTIALS:
        if not client_id or not client_secret:
            return TokenErrorResponse(
                error="invalid_client",
                error_description="Client authentication required",
            )

        client = oauth_service.verify_client_credentials(client_id, client_secret)
        if not client:
            return TokenErrorResponse(
                error="invalid_client",
                error_description="Invalid client credentials",
            )

        response, error = oauth_service.client_credentials_grant(client, scope)
        if error:
            return TokenErrorResponse(
                error=error.split(":")[0].strip(),
                error_description=error,
            )
        return response

    # Refresh Token Grant
    elif grant_type == GrantType.REFRESH_TOKEN:
        if not refresh_token:
            return TokenErrorResponse(
                error="invalid_request",
                error_description="refresh_token is required",
            )

        if not client_id:
            return TokenErrorResponse(
                error="invalid_client",
                error_description="client_id is required",
            )

        # Get client (may or may not require secret)
        client = oauth_service.get_client_by_client_id(client_id)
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
            client = oauth_service.verify_client_credentials(
                client_id, client_secret
            )
            if not client:
                return TokenErrorResponse(
                    error="invalid_client",
                    error_description="Invalid client credentials",
                )

        response, error = oauth_service.refresh_token_grant(
            client, refresh_token, scope
        )
        if error:
            return TokenErrorResponse(
                error=error.split(":")[0].strip(),
                error_description=error,
            )
        return response

    return TokenErrorResponse(
        error="unsupported_grant_type",
        error_description=f"Grant type '{grant_type}' is not supported",
    )


# Token Revocation (RFC 7009)


@router.post("/revoke", status_code=200)
async def revoke(
    token: str = Form(...),
    token_type_hint: Optional[str] = Form(default=None),
    credentials: tuple[Optional[str], Optional[str]] = Depends(parse_client_credentials),
):
    """
    OAuth 2.1 Token Revocation Endpoint (RFC 7009).

    Always returns 200 OK regardless of whether the token was valid.
    """
    client_id, client_secret = credentials
    client = None

    if client_id:
        if client_secret:
            client = oauth_service.verify_client_credentials(client_id, client_secret)
        else:
            client = oauth_service.get_client_by_client_id(client_id)

    oauth_service.revoke_token(token, token_type_hint, client)
    return {}


# Token Introspection (RFC 7662)


@router.post("/introspect", response_model=IntrospectionResponse)
async def introspect(
    token: str = Form(...),
    token_type_hint: Optional[str] = Form(default=None),
    credentials: tuple[Optional[str], Optional[str]] = Depends(parse_client_credentials),
):
    """
    OAuth 2.1 Token Introspection Endpoint (RFC 7662).

    Returns token metadata if active, or {active: false} otherwise.
    """
    client_id, client_secret = credentials

    # Client authentication is required for introspection
    if not client_id or not client_secret:
        raise HTTPException(
            status_code=401,
            detail="Client authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )

    client = oauth_service.verify_client_credentials(client_id, client_secret)
    if not client:
        raise HTTPException(
            status_code=401,
            detail="Invalid client credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    result = token_service.introspect_token(token, token_type_hint)
    return IntrospectionResponse(**result)


# Server Metadata (RFC 8414)


@router.get(
    "/.well-known/oauth-authorization-server", response_model=ServerMetadata
)
async def server_metadata():
    """
    OAuth 2.1 Authorization Server Metadata (RFC 8414).

    Returns server configuration for OAuth clients.
    """
    return ServerMetadata(
        issuer=settings.issuer,
        authorization_endpoint=f"{settings.issuer}/authorize",
        token_endpoint=f"{settings.issuer}/token",
        jwks_uri=f"{settings.issuer}/.well-known/jwks.json",
        revocation_endpoint=f"{settings.issuer}/revoke",
        revocation_endpoint_auth_methods_supported=["client_secret_basic", "client_secret_post"],
        introspection_endpoint=f"{settings.issuer}/introspect",
        introspection_endpoint_auth_methods_supported=["client_secret_basic", "client_secret_post"],
        grant_types_supported=["authorization_code", "client_credentials", "refresh_token"],
        response_types_supported=["code"],
        code_challenge_methods_supported=["S256"],
    )


@router.get("/.well-known/jwks.json", response_model=JWKSResponse)
async def jwks():
    """
    JSON Web Key Set (JWKS) endpoint.

    Returns the public key(s) used for signing JWTs, in JWK format.
    Clients use this to verify token signatures.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    import base64
    import hashlib

    # Load the public key
    public_key_pem = settings.public_key
    public_key = serialization.load_pem_public_key(
        public_key_pem.encode(), backend=default_backend()
    )

    # Get the RSA public numbers
    public_numbers = public_key.public_numbers()

    # Convert to bytes and base64url encode
    def int_to_base64url(n: int, length: int = None) -> str:
        """Convert integer to base64url-encoded string."""
        if length is None:
            length = (n.bit_length() + 7) // 8
        data = n.to_bytes(length, byteorder="big")
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    # Calculate key size in bytes
    key_size = (public_numbers.n.bit_length() + 7) // 8

    # Create key ID from public key hash
    n_bytes = public_numbers.n.to_bytes(key_size, byteorder="big")
    kid = base64.urlsafe_b64encode(hashlib.sha256(n_bytes).digest()[:8]).rstrip(b"=").decode("ascii")

    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": int_to_base64url(public_numbers.n, key_size),
        "e": int_to_base64url(public_numbers.e),
    }

    return JWKSResponse(keys=[jwk])
