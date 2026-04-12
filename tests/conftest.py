"""Pytest configuration and fixtures."""

import os
import json
import pytest
from typing import Generator

from fastapi.testclient import TestClient

# Set test environment before importing app
os.environ["DEBUG"] = "false"
os.environ["SECRET_KEY"] = "test-secret-key-for-testing"

from app.main import app
from app.storage import User, Client, get_storage, reset_storage
from app.utils.security import hash_password, generate_client_id, generate_client_secret


@pytest.fixture(scope="function", autouse=True)
def reset_storage_fixture():
    """Reset storage before each test."""
    reset_storage()
    yield
    # Cleanup after test
    reset_storage()


@pytest.fixture(scope="function")
def storage():
    """Get the storage instance."""
    return get_storage()


@pytest.fixture(scope="function")
def client() -> Generator[TestClient, None, None]:
    """Create a test client."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def test_user(storage) -> User:
    """Create a test user."""
    return storage.create_user(
        username="testuser",
        email="test@example.com",
        hashed_password=hash_password("testpassword123"),
    )


@pytest.fixture
def test_client_app(storage) -> tuple[Client, str]:
    """Create a test OAuth client. Returns (client, client_secret)."""
    client_id = generate_client_id()
    client_secret = generate_client_secret()

    client = storage.create_client(
        client_id=client_id,
        client_secret_hash=hash_password(client_secret),
        name="Test Application",
        description="A test OAuth client",
        redirect_uris=json.dumps(["http://localhost:3000/callback"]),
        grant_types=json.dumps(["authorization_code", "refresh_token", "client_credentials"]),
        scopes="read write",
        is_confidential=True,
    )
    return client, client_secret


@pytest.fixture
def public_client(storage) -> Client:
    """Create a public OAuth client (no secret)."""
    return storage.create_client(
        client_id=generate_client_id(),
        client_secret_hash=None,
        name="Public Test App",
        redirect_uris=json.dumps(["http://localhost:3000/callback"]),
        grant_types=json.dumps(["authorization_code", "refresh_token"]),
        scopes="read",
        is_confidential=False,
    )
