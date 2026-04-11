"""Tests for XAA (Cross App Access) functionality."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.allowed_domain import AllowedDomain
from app.services import jwks_service, xaa_service


class TestAllowedDomainManagement:
    """Tests for allowed domain CRUD operations."""

    def test_create_allowed_domain(self, client: TestClient):
        """Test creating a new allowed domain."""
        response = client.post(
            "/xaa/domains",
            json={
                "domain": "https://auth.example.com",
                "name": "Example Auth Provider",
                "description": "Test identity provider",
                "max_token_age_seconds": 300,
            },
        )
        assert response.status_code == 201

        data = response.json()
        assert data["domain"] == "https://auth.example.com"
        assert data["name"] == "Example Auth Provider"
        assert data["is_active"] is True
        assert data["require_sub"] is True
        assert data["require_email"] is False

    def test_create_allowed_domain_duplicate(self, client: TestClient, db: Session):
        """Test creating a duplicate domain fails."""
        # Create first domain
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Example Auth",
        )
        db.add(domain)
        db.commit()

        # Try to create duplicate
        response = client.post(
            "/xaa/domains",
            json={
                "domain": "https://auth.example.com",
                "name": "Duplicate",
            },
        )
        assert response.status_code == 400
        assert "already registered" in response.json()["detail"]

    def test_list_allowed_domains(self, client: TestClient, db: Session):
        """Test listing allowed domains."""
        # Create test domains
        for i in range(3):
            domain = AllowedDomain(
                domain=f"https://auth{i}.example.com",
                name=f"Auth Provider {i}",
            )
            db.add(domain)
        db.commit()

        response = client.get("/xaa/domains")
        assert response.status_code == 200

        data = response.json()
        assert len(data) >= 3

    def test_get_allowed_domain(self, client: TestClient, db: Session):
        """Test getting a specific domain."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Example Auth",
            description="Test provider",
        )
        db.add(domain)
        db.commit()

        response = client.get(f"/xaa/domains/{domain.id}")
        assert response.status_code == 200

        data = response.json()
        assert data["domain"] == "https://auth.example.com"
        assert data["name"] == "Example Auth"
        assert "effective_jwks_uri" in data
        assert "jwks_status" in data

    def test_update_allowed_domain(self, client: TestClient, db: Session):
        """Test updating an allowed domain."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Old Name",
        )
        db.add(domain)
        db.commit()

        response = client.patch(
            f"/xaa/domains/{domain.id}",
            json={"name": "New Name", "require_email": True},
        )
        assert response.status_code == 200

        data = response.json()
        assert data["name"] == "New Name"
        assert data["require_email"] is True

    def test_delete_allowed_domain(self, client: TestClient, db: Session):
        """Test deleting an allowed domain."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="To Delete",
        )
        db.add(domain)
        db.commit()
        domain_id = domain.id

        response = client.delete(f"/xaa/domains/{domain_id}")
        assert response.status_code == 204

        # Verify deleted
        response = client.get(f"/xaa/domains/{domain_id}")
        assert response.status_code == 404


class TestAllowedDomainModel:
    """Tests for AllowedDomain model methods."""

    def test_get_jwks_uri_default(self, db: Session):
        """Test default JWKS URI generation."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
        )
        assert domain.get_jwks_uri() == "https://auth.example.com/.well-known/jwks.json"

    def test_get_jwks_uri_custom(self, db: Session):
        """Test custom JWKS URI."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            jwks_uri="https://auth.example.com/custom/jwks",
        )
        assert domain.get_jwks_uri() == "https://auth.example.com/custom/jwks"

    def test_get_allowed_audiences(self, db: Session):
        """Test parsing allowed audiences."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            allowed_audiences="aud1, aud2, aud3",
        )
        audiences = domain.get_allowed_audiences()
        assert audiences == ["aud1", "aud2", "aud3"]

    def test_is_audience_allowed(self, db: Session):
        """Test audience validation."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            allowed_audiences="aud1, aud2",
        )
        assert domain.is_audience_allowed("aud1") is True
        assert domain.is_audience_allowed("aud3") is False
        assert domain.is_audience_allowed(["aud1", "aud3"]) is True

    def test_is_audience_allowed_no_restriction(self, db: Session):
        """Test that empty allowed_audiences allows any audience."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
        )
        assert domain.is_audience_allowed("any-audience") is True


class TestJWKSService:
    """Tests for JWKS service functions."""

    def test_get_cached_jwks_expired(self, db: Session):
        """Test that expired cache returns None."""
        from datetime import timedelta

        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            cached_jwks='{"keys": []}',
            jwks_cached_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )

        result = jwks_service.get_cached_jwks(domain)
        assert result is None

    def test_get_cached_jwks_valid(self, db: Session):
        """Test that valid cache returns JWKS."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            cached_jwks='{"keys": [{"kid": "key1"}]}',
            jwks_cached_at=datetime.now(timezone.utc),
        )

        result = jwks_service.get_cached_jwks(domain)
        assert result is not None
        assert "keys" in result
        assert len(result["keys"]) == 1

    def test_find_key_by_kid(self):
        """Test finding key by kid."""
        jwks = {
            "keys": [
                {"kid": "key1", "kty": "RSA"},
                {"kid": "key2", "kty": "RSA"},
            ]
        }

        key = jwks_service.find_key_by_kid(jwks, "key1")
        assert key is not None
        assert key["kid"] == "key1"

        key = jwks_service.find_key_by_kid(jwks, "nonexistent")
        assert key is None


class TestXAAService:
    """Tests for XAA service functions."""

    def test_extract_issuer_from_token(self):
        """Test extracting issuer from JWT."""
        from jose import jwt

        # Create a proper unsigned JWT for testing
        # The jose library's get_unverified_claims should work with this
        payload = {"iss": "https://auth.example.com", "sub": "user123"}

        # Create a JWT without signature verification requirement
        # We use HS256 with a dummy secret since we only need unverified claims
        token = jwt.encode(payload, "dummy-secret", algorithm="HS256")

        issuer = xaa_service.extract_issuer_from_token(token)
        assert issuer == "https://auth.example.com"

    def test_get_allowed_domain_by_issuer(self, db: Session):
        """Test finding allowed domain by issuer."""
        domain = AllowedDomain(
            domain="https://auth.example.com",
            name="Test",
            is_active=True,
        )
        db.add(domain)
        db.commit()

        # Test exact match
        result = xaa_service.get_allowed_domain_by_issuer(db, "https://auth.example.com")
        assert result is not None
        assert result.id == domain.id

        # Test with trailing slash
        result = xaa_service.get_allowed_domain_by_issuer(db, "https://auth.example.com/")
        assert result is not None

        # Test non-existent
        result = xaa_service.get_allowed_domain_by_issuer(db, "https://other.example.com")
        assert result is None


class TestXAATokenExchange:
    """Tests for XAA token exchange endpoint."""

    def test_token_exchange_invalid_grant_type(self, client: TestClient, test_client_app):
        """Test that invalid grant type is rejected."""
        oauth_client, client_secret = test_client_app

        response = client.post(
            "/xaa/token",
            data={
                "grant_type": "invalid_grant",
                "subject_token": "some_token",
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        assert response.status_code == 200

        data = response.json()
        assert data["error"] == "unsupported_grant_type"

    def test_token_exchange_missing_client(self, client: TestClient):
        """Test that missing client_id is rejected."""
        response = client.post(
            "/xaa/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": "some_token",
            },
        )
        assert response.status_code == 200

        data = response.json()
        assert data["error"] == "invalid_client"

    def test_token_exchange_unknown_issuer(
        self, client: TestClient, test_client_app, db: Session
    ):
        """Test that token from unknown issuer is rejected."""
        from jose import jwt

        oauth_client, client_secret = test_client_app

        # Create a token with unknown issuer using jose library
        payload = {"iss": "https://unknown.example.com", "sub": "user123"}
        token = jwt.encode(payload, "dummy-secret", algorithm="HS256")

        response = client.post(
            "/xaa/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": token,
                "client_id": oauth_client.client_id,
                "client_secret": client_secret,
            },
        )
        assert response.status_code == 200

        data = response.json()
        assert data["error"] == "invalid_token"
        assert "not in the list of allowed domains" in data["error_description"]


class TestXAATokenValidation:
    """Tests for XAA token validation endpoint."""

    def test_validate_token_invalid(self, client: TestClient):
        """Test validating an invalid token."""
        response = client.post(
            "/xaa/validate",
            json={"token": "invalid.token.here"},
        )
        assert response.status_code == 200

        data = response.json()
        assert data["valid"] is False
        assert data["error"] is not None
