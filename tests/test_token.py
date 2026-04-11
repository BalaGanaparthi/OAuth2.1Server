"""Tests for token service and utilities."""

import pytest

from app.utils.pkce import (
    generate_code_challenge,
    generate_code_verifier,
    is_valid_challenge,
    is_valid_verifier,
    verify_code_challenge,
)
from app.utils.security import (
    generate_authorization_code,
    generate_client_id,
    generate_client_secret,
    generate_csrf_token,
    generate_refresh_token,
    generate_token_id,
    get_expiry_time,
    get_utc_now,
    hash_password,
    is_expired,
    verify_password,
)


class TestPasswordHashing:
    """Tests for password hashing utilities."""

    def test_hash_and_verify_password(self):
        """Test password hashing and verification."""
        password = "my_secure_password_123"
        hashed = hash_password(password)

        assert hashed != password
        assert verify_password(password, hashed)
        assert not verify_password("wrong_password", hashed)

    def test_different_passwords_different_hashes(self):
        """Test that different passwords produce different hashes."""
        hash1 = hash_password("password1")
        hash2 = hash_password("password2")

        assert hash1 != hash2

    def test_same_password_different_hashes(self):
        """Test that same password produces different hashes (salt)."""
        password = "same_password"
        hash1 = hash_password(password)
        hash2 = hash_password(password)

        # Due to salt, hashes should be different
        assert hash1 != hash2
        # But both should verify
        assert verify_password(password, hash1)
        assert verify_password(password, hash2)


class TestTokenGeneration:
    """Tests for token generation utilities."""

    def test_generate_client_id(self):
        """Test client ID generation."""
        client_id = generate_client_id()

        assert len(client_id) > 20
        assert client_id.isalnum() or "-" in client_id or "_" in client_id

    def test_generate_client_secret(self):
        """Test client secret generation."""
        secret = generate_client_secret()

        assert len(secret) > 40

    def test_generate_authorization_code(self):
        """Test authorization code generation."""
        code = generate_authorization_code()

        assert len(code) > 60

    def test_generate_refresh_token(self):
        """Test refresh token generation."""
        token = generate_refresh_token()

        assert len(token) > 60

    def test_generate_token_id(self):
        """Test JWT token ID (jti) generation."""
        jti = generate_token_id()

        assert len(jti) > 20

    def test_generate_csrf_token(self):
        """Test CSRF token generation."""
        csrf = generate_csrf_token()

        assert len(csrf) > 20

    def test_tokens_are_unique(self):
        """Test that generated tokens are unique."""
        tokens = [generate_refresh_token() for _ in range(100)]

        assert len(tokens) == len(set(tokens))


class TestTimeUtilities:
    """Tests for time-related utilities."""

    def test_get_utc_now(self):
        """Test getting current UTC time."""
        now = get_utc_now()

        assert now.tzinfo is not None

    def test_get_expiry_time_minutes(self):
        """Test calculating expiry time with minutes."""
        now = get_utc_now()
        expiry = get_expiry_time(minutes=15)

        assert expiry > now
        # Should be approximately 15 minutes in the future
        diff = (expiry - now).total_seconds()
        assert 14 * 60 < diff < 16 * 60

    def test_get_expiry_time_days(self):
        """Test calculating expiry time with days."""
        now = get_utc_now()
        expiry = get_expiry_time(days=7)

        assert expiry > now
        # Should be approximately 7 days in the future
        diff = (expiry - now).total_seconds()
        assert 6 * 24 * 60 * 60 < diff < 8 * 24 * 60 * 60

    def test_is_expired(self):
        """Test expiration checking."""
        past = get_expiry_time(minutes=-5)  # 5 minutes ago
        future = get_expiry_time(minutes=5)  # 5 minutes from now

        assert is_expired(past)
        assert not is_expired(future)


class TestPKCE:
    """Tests for PKCE utilities."""

    def test_generate_code_verifier_default_length(self):
        """Test code verifier generation with default length."""
        verifier = generate_code_verifier()

        assert len(verifier) == 64
        assert is_valid_verifier(verifier)

    def test_generate_code_verifier_custom_length(self):
        """Test code verifier generation with custom length."""
        verifier = generate_code_verifier(length=43)
        assert len(verifier) == 43

        verifier = generate_code_verifier(length=128)
        assert len(verifier) == 128

    def test_generate_code_verifier_invalid_length(self):
        """Test code verifier generation with invalid length."""
        with pytest.raises(ValueError):
            generate_code_verifier(length=42)  # Too short

        with pytest.raises(ValueError):
            generate_code_verifier(length=129)  # Too long

    def test_generate_code_challenge(self):
        """Test code challenge generation."""
        verifier = generate_code_verifier()
        challenge = generate_code_challenge(verifier)

        assert len(challenge) == 43  # SHA256 base64url is 43 chars
        assert is_valid_challenge(challenge)

    def test_generate_code_challenge_only_s256(self):
        """Test that only S256 method is allowed."""
        verifier = generate_code_verifier()

        with pytest.raises(ValueError):
            generate_code_challenge(verifier, method="plain")

    def test_verify_code_challenge_valid(self):
        """Test PKCE verification with valid verifier."""
        verifier = generate_code_verifier()
        challenge = generate_code_challenge(verifier)

        assert verify_code_challenge(verifier, challenge)

    def test_verify_code_challenge_invalid(self):
        """Test PKCE verification with invalid verifier."""
        verifier1 = generate_code_verifier()
        verifier2 = generate_code_verifier()
        challenge = generate_code_challenge(verifier1)

        assert not verify_code_challenge(verifier2, challenge)

    def test_is_valid_verifier(self):
        """Test verifier validation."""
        assert is_valid_verifier("a" * 43)  # Min length
        assert is_valid_verifier("a" * 128)  # Max length
        assert not is_valid_verifier("a" * 42)  # Too short
        assert not is_valid_verifier("a" * 129)  # Too long
        assert not is_valid_verifier("")  # Empty
        assert not is_valid_verifier("abc!@#")  # Invalid chars

    def test_is_valid_challenge(self):
        """Test challenge validation."""
        verifier = generate_code_verifier()
        challenge = generate_code_challenge(verifier)

        assert is_valid_challenge(challenge)
        assert not is_valid_challenge("")
        assert not is_valid_challenge("a" * 42)  # Wrong length
        assert not is_valid_challenge("a" * 44)  # Wrong length
