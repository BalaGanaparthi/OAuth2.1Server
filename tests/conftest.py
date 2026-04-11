"""Pytest configuration and fixtures."""

import os
import pytest
from typing import Generator

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Set test environment before importing app
os.environ["DATABASE_URL"] = "sqlite:///./test_oauth.db"
os.environ["DEBUG"] = "false"

from app.database import Base, get_db
from app.main import app
from app.models import User, Client
from app.utils.security import hash_password, generate_client_id, generate_client_secret
import json


# Test database setup
TEST_DATABASE_URL = "sqlite:///./test_oauth.db"
engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(scope="function")
def db() -> Generator[Session, None, None]:
    """Create a fresh database for each test."""
    # Create tables
    Base.metadata.create_all(bind=engine)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        # Drop all tables after test
        Base.metadata.drop_all(bind=engine)


@pytest.fixture(scope="function")
def client(db: Session) -> Generator[TestClient, None, None]:
    """Create a test client with database dependency override."""
    def override_get_db():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def test_user(db: Session) -> User:
    """Create a test user."""
    user = User(
        username="testuser",
        email="test@example.com",
        hashed_password=hash_password("testpassword123"),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture
def test_client_app(db: Session) -> tuple[Client, str]:
    """Create a test OAuth client. Returns (client, client_secret)."""
    client_id = generate_client_id()
    client_secret = generate_client_secret()

    client = Client(
        client_id=client_id,
        client_secret_hash=hash_password(client_secret),
        name="Test Application",
        description="A test OAuth client",
        redirect_uris=json.dumps(["http://localhost:3000/callback"]),
        grant_types=json.dumps(["authorization_code", "refresh_token", "client_credentials"]),
        scopes="read write",
        is_confidential=True,
    )
    db.add(client)
    db.commit()
    db.refresh(client)
    return client, client_secret


@pytest.fixture
def public_client(db: Session) -> Client:
    """Create a public OAuth client (no secret)."""
    client = Client(
        client_id=generate_client_id(),
        client_secret_hash=None,
        name="Public Test App",
        redirect_uris=json.dumps(["http://localhost:3000/callback"]),
        grant_types=json.dumps(["authorization_code", "refresh_token"]),
        scopes="read",
        is_confidential=False,
    )
    db.add(client)
    db.commit()
    db.refresh(client)
    return client
