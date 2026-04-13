"""OAuth 2.1 request and response schemas."""

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class GrantType(str, Enum):
    """OAuth 2.1 grant types."""

    AUTHORIZATION_CODE = "authorization_code"
    CLIENT_CREDENTIALS = "client_credentials"
    REFRESH_TOKEN = "refresh_token"


class ResponseType(str, Enum):
    """OAuth 2.1 response types."""

    CODE = "code"


class CodeChallengeMethod(str, Enum):
    """PKCE code challenge methods. OAuth 2.1 only allows S256."""

    S256 = "S256"


class TokenType(str, Enum):
    """OAuth token types."""

    BEARER = "Bearer"


# Authorization Request/Response


class AuthorizationRequest(BaseModel):
    """Authorization endpoint request parameters."""

    response_type: ResponseType
    client_id: str
    redirect_uri: str
    scope: Optional[str] = None
    state: Optional[str] = None

    # PKCE - required in OAuth 2.1
    code_challenge: str
    code_challenge_method: CodeChallengeMethod = CodeChallengeMethod.S256

    @field_validator("code_challenge_method")
    @classmethod
    def validate_code_challenge_method(cls, v: CodeChallengeMethod) -> CodeChallengeMethod:
        """OAuth 2.1 requires S256 method."""
        if v != CodeChallengeMethod.S256:
            raise ValueError("OAuth 2.1 requires code_challenge_method=S256")
        return v


class AuthorizationResponse(BaseModel):
    """Authorization endpoint success response (via redirect)."""

    code: str
    state: Optional[str] = None


class AuthorizationError(BaseModel):
    """Authorization endpoint error response (via redirect)."""

    error: str
    error_description: Optional[str] = None
    state: Optional[str] = None


# Token Request/Response


class TokenRequest(BaseModel):
    """Token endpoint request - base class."""

    grant_type: GrantType
    client_id: Optional[str] = None  # Can be in Authorization header
    client_secret: Optional[str] = None  # Can be in Authorization header


class AuthorizationCodeTokenRequest(TokenRequest):
    """Token request for authorization_code grant."""

    grant_type: GrantType = GrantType.AUTHORIZATION_CODE
    code: str
    redirect_uri: str
    code_verifier: str  # PKCE verifier


class ClientCredentialsTokenRequest(TokenRequest):
    """Token request for client_credentials grant."""

    grant_type: GrantType = GrantType.CLIENT_CREDENTIALS
    scope: Optional[str] = None


class RefreshTokenRequest(TokenRequest):
    """Token request for refresh_token grant."""

    grant_type: GrantType = GrantType.REFRESH_TOKEN
    refresh_token: str
    scope: Optional[str] = None


class TokenResponse(BaseModel):
    """Token endpoint success response."""

    access_token: str
    token_type: TokenType = TokenType.BEARER
    expires_in: int = Field(description="Token lifetime in seconds")
    refresh_token: Optional[str] = None
    scope: Optional[str] = None


class TokenErrorResponse(BaseModel):
    """Token endpoint error response."""

    error: str
    error_description: Optional[str] = None


# Token Introspection (RFC 7662)


class IntrospectionRequest(BaseModel):
    """Token introspection request."""

    token: str
    token_type_hint: Optional[str] = None  # "access_token" or "refresh_token"


class IntrospectionResponse(BaseModel):
    """Token introspection response."""

    active: bool
    scope: Optional[str] = None
    client_id: Optional[str] = None
    username: Optional[str] = None
    token_type: Optional[str] = None
    exp: Optional[int] = None  # Expiration timestamp
    iat: Optional[int] = None  # Issued at timestamp
    sub: Optional[str] = None  # Subject (user ID)
    aud: Optional[str] = None  # Audience
    iss: Optional[str] = None  # Issuer


# Token Revocation (RFC 7009)


class RevocationRequest(BaseModel):
    """Token revocation request."""

    token: str
    token_type_hint: Optional[str] = None  # "access_token" or "refresh_token"


# Server Metadata (RFC 8414)


class ServerMetadata(BaseModel):
    """OAuth 2.1 Authorization Server Metadata."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    token_endpoint_auth_methods_supported: list[str] = ["client_secret_basic", "client_secret_post"]
    revocation_endpoint: Optional[str] = None
    revocation_endpoint_auth_methods_supported: Optional[list[str]] = None
    introspection_endpoint: Optional[str] = None
    introspection_endpoint_auth_methods_supported: Optional[list[str]] = None
    grant_types_supported: list[str] = ["authorization_code", "client_credentials", "refresh_token"]
    response_types_supported: list[str] = ["code"]
    scopes_supported: Optional[list[str]] = None
    code_challenge_methods_supported: list[str] = ["S256"]


class JWKSResponse(BaseModel):
    """JSON Web Key Set response."""

    keys: list[dict]
