"""Tests for OAuth 2.1 endpoints."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import Client, User
from app.utils.pkce import generate_code_challenge, generate_code_verifier


class TestServerMetadata:
    """Tests for OAuth server metadata endpoint."""

    def test_get_server_metadata(self, client: TestClient):
        """Test retrieving server metadata."""
        response = client.get("/.well-known/oauth-authorization-server")
        assert response.status_code == 200

        data = response.json()
        assert "issuer" in data
        assert "authorization_endpoint" in data
        assert "token_endpoint" in data
        assert "S256" in data["code_challenge_methods_supported"]
        assert "authorization_code" in data["grant_types_supported"]
        assert "client_credentials" in data["grant_types_supported"]
        assert "refresh_token" in data["grant_types_supported"]


class TestClientManagement:
    """Tests for client registration and management."""

    def test_create_client(self, client: TestClient):
        """Test creating a new OAuth client."""
        response = client.post(
            "/clients",
            json={
                "name": "My App",
                "redirect_uris": ["http://localhost:3000/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
            },
        )
        assert response.status_code == 201

        data = response.json()
        assert data["name"] == "My App"
        assert "client_id" in data
        assert "client_secret" in data  # Only returned at creation
        assert data["is_confidential"] is True

    def test_list_clients(self, client: TestClient, test_client_app):
        """Test listing OAuth clients."""
        response = client.get("/clients")
        assert response.status_code == 200

        data = response.json()
        assert len(data) >= 1

    def test_get_client(self, client: TestClient, test_client_app):
        """Test getting a specific client."""
        oauth_client, _ = test_client_app
        response = client.get(f"/clients/{oauth_client.client_id}")
        assert response.status_code == 200

        data = response.json()
        assert data["client_id"] == oauth_client.client_id
        assert "client_secret" not in data  # Never returned after creation


class TestClientCredentialsGrant:
    """Tests for client credentials grant type."""

    def test_client_credentials_grant(self, client: TestClient, test_client_app):
        """Test client credentials grant flow."""
        oauth_client, client_secret = test_client_app

        response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
                "scope": "read",
            },
        )
        assert response.status_code == 200

        data = response.json()
        assert "access_token" in data
        assert data["token_type"] == "Bearer"
        assert "expires_in" in data
        assert data.get("refresh_token") is None  # No refresh token for client credentials

    def test_client_credentials_invalid_secret(self, client: TestClient, test_client_app):
        """Test client credentials with wrong secret."""
        oauth_client, _ = test_client_app

        response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": oauth_client.client_id,
                "client_secret": "wrong_secret",
            },
        )
        assert response.status_code == 200  # OAuth returns 200 with error

        data = response.json()
        assert data["error"] == "invalid_client"


class TestTokenIntrospection:
    """Tests for token introspection endpoint."""

    def test_introspect_valid_token(self, client: TestClient, test_client_app):
        """Test introspecting a valid access token."""
        oauth_client, client_secret = test_client_app

        # First, get a token
        token_response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        access_token = token_response.json()["access_token"]

        # Introspect the token
        response = client.post(
            "/introspect",
            data={"token": access_token},
            auth=(oauth_client.client_id, client_secret),
        )
        assert response.status_code == 200

        data = response.json()
        assert data["active"] is True
        assert data["client_id"] == oauth_client.client_id
        assert data["token_type"] == "Bearer"

    def test_introspect_invalid_token(self, client: TestClient, test_client_app):
        """Test introspecting an invalid token."""
        oauth_client, client_secret = test_client_app

        response = client.post(
            "/introspect",
            data={"token": "invalid_token"},
            auth=(oauth_client.client_id, client_secret),
        )
        assert response.status_code == 200

        data = response.json()
        assert data["active"] is False


class TestTokenRevocation:
    """Tests for token revocation endpoint."""

    def test_revoke_access_token(self, client: TestClient, test_client_app):
        """Test revoking an access token."""
        oauth_client, client_secret = test_client_app

        # Get a token
        token_response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        access_token = token_response.json()["access_token"]

        # Revoke it
        response = client.post(
            "/revoke",
            data={
                "token": access_token,
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        assert response.status_code == 200

        # Verify it's no longer active
        introspect_response = client.post(
            "/introspect",
            data={"token": access_token},
            auth=(oauth_client.client_id, client_secret),
        )
        assert introspect_response.json()["active"] is False

    def test_revoke_nonexistent_token(self, client: TestClient, test_client_app):
        """Test that revoking a nonexistent token succeeds (per RFC 7009)."""
        oauth_client, client_secret = test_client_app

        response = client.post(
            "/revoke",
            data={
                "token": "nonexistent_token",
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        # RFC 7009 says this should succeed
        assert response.status_code == 200


class TestPKCE:
    """Tests for PKCE functionality."""

    def test_pkce_code_generation(self):
        """Test PKCE code verifier and challenge generation."""
        verifier = generate_code_verifier()
        assert len(verifier) >= 43
        assert len(verifier) <= 128

        challenge = generate_code_challenge(verifier)
        assert len(challenge) == 43  # SHA256 base64url is always 43 chars

    def test_authorization_requires_pkce(self, client: TestClient, test_client_app):
        """Test that authorization endpoint requires PKCE."""
        oauth_client, _ = test_client_app

        # Try without code_challenge - should fail
        response = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": oauth_client.client_id,
                "redirect_uri": "http://localhost:3000/callback",
            },
            follow_redirects=False,
        )
        # Should get an error page since PKCE is required
        assert response.status_code in [400, 422]


class TestHealthCheck:
    """Tests for health check endpoint."""

    def test_health_check(self, client: TestClient):
        """Test health check endpoint."""
        response = client.get("/health")
        assert response.status_code == 200

        data = response.json()
        assert data["status"] == "healthy"
