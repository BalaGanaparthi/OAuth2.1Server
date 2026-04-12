"""In-memory storage with TTL support for OAuth 2.1 Server."""

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


def get_utc_now() -> datetime:
    """Get current UTC time."""
    return datetime.now(timezone.utc)


@dataclass
class User:
    """User model for in-memory storage."""
    id: int
    username: str
    email: str
    hashed_password: str
    is_active: bool = True
    created_at: datetime = field(default_factory=get_utc_now)
    updated_at: datetime = field(default_factory=get_utc_now)


@dataclass
class Client:
    """OAuth Client model for in-memory storage."""
    id: int
    client_id: str
    client_secret_hash: Optional[str]
    name: str
    description: Optional[str]
    redirect_uris: str  # JSON array string
    grant_types: str  # JSON array string
    scopes: str = ""
    is_confidential: bool = True
    is_active: bool = True
    created_at: datetime = field(default_factory=get_utc_now)
    updated_at: datetime = field(default_factory=get_utc_now)

    def get_redirect_uris(self) -> list[str]:
        import json
        return json.loads(self.redirect_uris) if self.redirect_uris else []

    def get_grant_types(self) -> list[str]:
        import json
        return json.loads(self.grant_types) if self.grant_types else []

    def get_scopes(self) -> list[str]:
        return self.scopes.split() if self.scopes else []

    def is_redirect_uri_valid(self, uri: str) -> bool:
        return uri in self.get_redirect_uris()

    def is_grant_type_allowed(self, grant_type: str) -> bool:
        return grant_type in self.get_grant_types()

    def is_scope_allowed(self, scope: str) -> bool:
        allowed = self.get_scopes()
        if not allowed:
            return True
        return scope in allowed


@dataclass
class AuthorizationCode:
    """Authorization code model for in-memory storage."""
    id: int
    code: str
    client_id: int
    user_id: int
    redirect_uri: str
    scopes: str
    state: Optional[str]
    code_challenge: str
    code_challenge_method: str
    expires_at: datetime
    used: bool = False
    created_at: datetime = field(default_factory=get_utc_now)

    def is_expired(self) -> bool:
        return get_utc_now() > self.expires_at

    def get_scopes(self) -> list[str]:
        return self.scopes.split() if self.scopes else []


@dataclass
class AccessToken:
    """Access token model for in-memory storage."""
    id: int
    token_id: str  # JWT ID (jti)
    client_id: int
    user_id: Optional[int]
    scopes: str
    expires_at: datetime
    revoked: bool = False
    created_at: datetime = field(default_factory=get_utc_now)

    def is_expired(self) -> bool:
        return get_utc_now() > self.expires_at

    def is_valid(self) -> bool:
        return not self.revoked and not self.is_expired()

    def get_scopes(self) -> list[str]:
        return self.scopes.split() if self.scopes else []


@dataclass
class RefreshToken:
    """Refresh token model for in-memory storage."""
    id: int
    token: str
    client_id: int
    user_id: int
    access_token_id: Optional[int]
    scopes: str
    expires_at: datetime
    revoked: bool = False
    created_at: datetime = field(default_factory=get_utc_now)

    def is_expired(self) -> bool:
        return get_utc_now() > self.expires_at

    def is_valid(self) -> bool:
        return not self.revoked and not self.is_expired()

    def get_scopes(self) -> list[str]:
        return self.scopes.split() if self.scopes else []


@dataclass
class AllowedDomain:
    """Allowed domain model for XAA."""
    id: int
    domain: str
    name: str
    description: Optional[str] = None
    jwks_uri: Optional[str] = None
    openid_configuration_uri: Optional[str] = None
    allowed_audiences: Optional[str] = None
    require_sub: bool = True
    require_email: bool = False
    max_token_age_seconds: int = 300
    is_active: bool = True
    created_at: datetime = field(default_factory=get_utc_now)
    updated_at: datetime = field(default_factory=get_utc_now)
    cached_jwks: Optional[str] = None
    jwks_cached_at: Optional[datetime] = None

    def get_jwks_uri(self) -> str:
        if self.jwks_uri:
            return self.jwks_uri
        domain = self.domain.rstrip("/")
        return f"{domain}/.well-known/jwks.json"

    def get_openid_configuration_uri(self) -> str:
        if self.openid_configuration_uri:
            return self.openid_configuration_uri
        domain = self.domain.rstrip("/")
        return f"{domain}/.well-known/openid-configuration"

    def get_allowed_audiences(self) -> list[str]:
        if not self.allowed_audiences:
            return []
        return [aud.strip() for aud in self.allowed_audiences.split(",") if aud.strip()]

    def is_audience_allowed(self, audience: str | list[str]) -> bool:
        allowed = self.get_allowed_audiences()
        if not allowed:
            return True
        if isinstance(audience, str):
            return audience in allowed
        return any(aud in allowed for aud in audience)


class InMemoryStorage:
    """Thread-safe in-memory storage with automatic TTL cleanup."""

    # Default TTL for tokens (15 minutes)
    DEFAULT_TTL_SECONDS = 15 * 60

    def __init__(self, cleanup_interval: int = 60):
        """Initialize storage with optional cleanup interval in seconds."""
        self._lock = threading.RLock()

        # ID counters
        self._user_id_counter = 0
        self._client_id_counter = 0
        self._auth_code_id_counter = 0
        self._access_token_id_counter = 0
        self._refresh_token_id_counter = 0
        self._domain_id_counter = 0

        # Storage dictionaries
        self._users: dict[int, User] = {}
        self._users_by_username: dict[str, int] = {}
        self._users_by_email: dict[str, int] = {}

        self._clients: dict[int, Client] = {}
        self._clients_by_client_id: dict[str, int] = {}

        self._auth_codes: dict[int, AuthorizationCode] = {}
        self._auth_codes_by_code: dict[str, int] = {}

        self._access_tokens: dict[int, AccessToken] = {}
        self._access_tokens_by_jti: dict[str, int] = {}

        self._refresh_tokens: dict[int, RefreshToken] = {}
        self._refresh_tokens_by_token: dict[str, int] = {}

        self._domains: dict[int, AllowedDomain] = {}
        self._domains_by_domain: dict[str, int] = {}

        # Start cleanup thread
        self._cleanup_interval = cleanup_interval
        self._stop_cleanup = threading.Event()
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()

    def _cleanup_loop(self):
        """Background thread to clean up expired entries."""
        while not self._stop_cleanup.wait(self._cleanup_interval):
            self.cleanup_expired()

    def cleanup_expired(self) -> int:
        """Remove expired tokens and authorization codes. Returns count of removed items."""
        removed = 0
        now = get_utc_now()

        with self._lock:
            # Clean up expired auth codes
            expired_codes = [
                id for id, code in self._auth_codes.items()
                if code.is_expired()
            ]
            for id in expired_codes:
                code = self._auth_codes.pop(id)
                self._auth_codes_by_code.pop(code.code, None)
                removed += 1

            # Clean up expired access tokens
            expired_access = [
                id for id, token in self._access_tokens.items()
                if token.is_expired()
            ]
            for id in expired_access:
                token = self._access_tokens.pop(id)
                self._access_tokens_by_jti.pop(token.token_id, None)
                removed += 1

            # Clean up expired refresh tokens
            expired_refresh = [
                id for id, token in self._refresh_tokens.items()
                if token.is_expired()
            ]
            for id in expired_refresh:
                token = self._refresh_tokens.pop(id)
                self._refresh_tokens_by_token.pop(token.token, None)
                removed += 1

        return removed

    def stop(self):
        """Stop the cleanup thread."""
        self._stop_cleanup.set()
        self._cleanup_thread.join(timeout=5)

    # User operations
    def create_user(self, username: str, email: str, hashed_password: str) -> User:
        with self._lock:
            self._user_id_counter += 1
            user = User(
                id=self._user_id_counter,
                username=username,
                email=email,
                hashed_password=hashed_password,
            )
            self._users[user.id] = user
            self._users_by_username[username] = user.id
            self._users_by_email[email] = user.id
            return user

    def get_user_by_id(self, user_id: int) -> Optional[User]:
        with self._lock:
            return self._users.get(user_id)

    def get_user_by_username(self, username: str) -> Optional[User]:
        with self._lock:
            user_id = self._users_by_username.get(username)
            return self._users.get(user_id) if user_id else None

    def get_user_by_email(self, email: str) -> Optional[User]:
        with self._lock:
            user_id = self._users_by_email.get(email)
            return self._users.get(user_id) if user_id else None

    def update_user(self, user: User) -> User:
        with self._lock:
            user.updated_at = get_utc_now()
            self._users[user.id] = user
            return user

    def delete_user(self, user_id: int) -> bool:
        with self._lock:
            user = self._users.pop(user_id, None)
            if user:
                self._users_by_username.pop(user.username, None)
                self._users_by_email.pop(user.email, None)
                return True
            return False

    def list_users(self, skip: int = 0, limit: int = 100, active_only: bool = True) -> list[User]:
        with self._lock:
            users = list(self._users.values())
            if active_only:
                users = [u for u in users if u.is_active]
            return users[skip:skip + limit]

    # Client operations
    def create_client(
        self,
        client_id: str,
        client_secret_hash: Optional[str],
        name: str,
        redirect_uris: str,
        grant_types: str,
        description: Optional[str] = None,
        scopes: str = "",
        is_confidential: bool = True,
    ) -> Client:
        with self._lock:
            self._client_id_counter += 1
            client = Client(
                id=self._client_id_counter,
                client_id=client_id,
                client_secret_hash=client_secret_hash,
                name=name,
                description=description,
                redirect_uris=redirect_uris,
                grant_types=grant_types,
                scopes=scopes,
                is_confidential=is_confidential,
            )
            self._clients[client.id] = client
            self._clients_by_client_id[client_id] = client.id
            return client

    def get_client_by_id(self, id: int) -> Optional[Client]:
        with self._lock:
            return self._clients.get(id)

    def get_client_by_client_id(self, client_id: str) -> Optional[Client]:
        with self._lock:
            id = self._clients_by_client_id.get(client_id)
            return self._clients.get(id) if id else None

    def update_client(self, client: Client) -> Client:
        with self._lock:
            client.updated_at = get_utc_now()
            self._clients[client.id] = client
            return client

    def delete_client(self, client_id: str) -> bool:
        with self._lock:
            id = self._clients_by_client_id.pop(client_id, None)
            if id:
                self._clients.pop(id, None)
                return True
            return False

    def list_clients(self, skip: int = 0, limit: int = 100) -> list[Client]:
        with self._lock:
            clients = list(self._clients.values())
            return clients[skip:skip + limit]

    # Authorization code operations
    def create_auth_code(
        self,
        code: str,
        client_id: int,
        user_id: int,
        redirect_uri: str,
        scopes: str,
        code_challenge: str,
        code_challenge_method: str,
        expires_at: datetime,
        state: Optional[str] = None,
    ) -> AuthorizationCode:
        with self._lock:
            self._auth_code_id_counter += 1
            auth_code = AuthorizationCode(
                id=self._auth_code_id_counter,
                code=code,
                client_id=client_id,
                user_id=user_id,
                redirect_uri=redirect_uri,
                scopes=scopes,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                expires_at=expires_at,
            )
            self._auth_codes[auth_code.id] = auth_code
            self._auth_codes_by_code[code] = auth_code.id
            return auth_code

    def get_auth_code_by_code(self, code: str) -> Optional[AuthorizationCode]:
        with self._lock:
            id = self._auth_codes_by_code.get(code)
            return self._auth_codes.get(id) if id else None

    def mark_auth_code_used(self, code: str) -> bool:
        with self._lock:
            id = self._auth_codes_by_code.get(code)
            if id and id in self._auth_codes:
                self._auth_codes[id].used = True
                return True
            return False

    # Access token operations
    def create_access_token(
        self,
        token_id: str,
        client_id: int,
        scopes: str,
        expires_at: datetime,
        user_id: Optional[int] = None,
    ) -> AccessToken:
        with self._lock:
            self._access_token_id_counter += 1
            access_token = AccessToken(
                id=self._access_token_id_counter,
                token_id=token_id,
                client_id=client_id,
                user_id=user_id,
                scopes=scopes,
                expires_at=expires_at,
            )
            self._access_tokens[access_token.id] = access_token
            self._access_tokens_by_jti[token_id] = access_token.id
            return access_token

    def get_access_token_by_id(self, id: int) -> Optional[AccessToken]:
        with self._lock:
            return self._access_tokens.get(id)

    def get_access_token_by_jti(self, jti: str) -> Optional[AccessToken]:
        with self._lock:
            id = self._access_tokens_by_jti.get(jti)
            return self._access_tokens.get(id) if id else None

    def revoke_access_token(self, token_id: str) -> bool:
        with self._lock:
            id = self._access_tokens_by_jti.get(token_id)
            if id and id in self._access_tokens:
                self._access_tokens[id].revoked = True
                return True
            return False

    def revoke_access_token_by_id(self, id: int) -> bool:
        with self._lock:
            if id in self._access_tokens:
                self._access_tokens[id].revoked = True
                return True
            return False

    def revoke_all_access_tokens_for_user(self, user_id: int) -> int:
        with self._lock:
            count = 0
            for token in self._access_tokens.values():
                if token.user_id == user_id and not token.revoked:
                    token.revoked = True
                    count += 1
            return count

    # Refresh token operations
    def create_refresh_token(
        self,
        token: str,
        client_id: int,
        user_id: int,
        scopes: str,
        expires_at: datetime,
        access_token_id: Optional[int] = None,
    ) -> RefreshToken:
        with self._lock:
            self._refresh_token_id_counter += 1
            refresh_token = RefreshToken(
                id=self._refresh_token_id_counter,
                token=token,
                client_id=client_id,
                user_id=user_id,
                access_token_id=access_token_id,
                scopes=scopes,
                expires_at=expires_at,
            )
            self._refresh_tokens[refresh_token.id] = refresh_token
            self._refresh_tokens_by_token[token] = refresh_token.id
            return refresh_token

    def get_refresh_token_by_token(self, token: str) -> Optional[RefreshToken]:
        with self._lock:
            id = self._refresh_tokens_by_token.get(token)
            return self._refresh_tokens.get(id) if id else None

    def revoke_refresh_token(self, token: str) -> bool:
        with self._lock:
            id = self._refresh_tokens_by_token.get(token)
            if id and id in self._refresh_tokens:
                self._refresh_tokens[id].revoked = True
                return True
            return False

    def revoke_refresh_token_by_id(self, id: int) -> bool:
        with self._lock:
            if id in self._refresh_tokens:
                self._refresh_tokens[id].revoked = True
                return True
            return False

    def revoke_all_refresh_tokens_for_user(self, user_id: int) -> int:
        with self._lock:
            count = 0
            for token in self._refresh_tokens.values():
                if token.user_id == user_id and not token.revoked:
                    token.revoked = True
                    count += 1
            return count

    # Allowed domain operations
    def create_allowed_domain(
        self,
        domain: str,
        name: str,
        description: Optional[str] = None,
        jwks_uri: Optional[str] = None,
        allowed_audiences: Optional[str] = None,
        require_sub: bool = True,
        require_email: bool = False,
        max_token_age_seconds: int = 300,
    ) -> AllowedDomain:
        with self._lock:
            self._domain_id_counter += 1
            allowed_domain = AllowedDomain(
                id=self._domain_id_counter,
                domain=domain.rstrip("/"),
                name=name,
                description=description,
                jwks_uri=jwks_uri,
                allowed_audiences=allowed_audiences,
                require_sub=require_sub,
                require_email=require_email,
                max_token_age_seconds=max_token_age_seconds,
            )
            self._domains[allowed_domain.id] = allowed_domain
            self._domains_by_domain[allowed_domain.domain] = allowed_domain.id
            return allowed_domain

    def get_allowed_domain_by_id(self, id: int) -> Optional[AllowedDomain]:
        with self._lock:
            return self._domains.get(id)

    def get_allowed_domain_by_issuer(self, issuer: str) -> Optional[AllowedDomain]:
        with self._lock:
            normalized = issuer.rstrip("/")
            id = self._domains_by_domain.get(normalized)
            if id:
                domain = self._domains.get(id)
                if domain and domain.is_active:
                    return domain
            # Try with trailing slash
            id = self._domains_by_domain.get(f"{normalized}/")
            if id:
                domain = self._domains.get(id)
                if domain and domain.is_active:
                    return domain
            return None

    def update_allowed_domain(self, domain: AllowedDomain) -> AllowedDomain:
        with self._lock:
            domain.updated_at = get_utc_now()
            self._domains[domain.id] = domain
            return domain

    def delete_allowed_domain(self, domain_id: int) -> bool:
        with self._lock:
            domain = self._domains.pop(domain_id, None)
            if domain:
                self._domains_by_domain.pop(domain.domain, None)
                return True
            return False

    def list_allowed_domains(
        self, skip: int = 0, limit: int = 100, active_only: bool = True
    ) -> list[AllowedDomain]:
        with self._lock:
            domains = list(self._domains.values())
            if active_only:
                domains = [d for d in domains if d.is_active]
            return domains[skip:skip + limit]


# Global storage instance
_storage: Optional[InMemoryStorage] = None


def get_storage() -> InMemoryStorage:
    """Get the global storage instance."""
    global _storage
    if _storage is None:
        _storage = InMemoryStorage()
    return _storage


def reset_storage() -> None:
    """Reset the global storage (for testing)."""
    global _storage
    if _storage:
        _storage.stop()
    _storage = InMemoryStorage()
