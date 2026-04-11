"""PKCE (Proof Key for Code Exchange) utilities for OAuth 2.1."""

import base64
import hashlib
import re


def generate_code_verifier(length: int = 64) -> str:
    """
    Generate a cryptographically random code verifier.

    Per RFC 7636, the code verifier must be:
    - Between 43 and 128 characters
    - Using only unreserved URI characters: [A-Z], [a-z], [0-9], "-", ".", "_", "~"
    """
    import secrets

    if length < 43 or length > 128:
        raise ValueError("Code verifier length must be between 43 and 128")

    # Generate random bytes and encode as base64url (without padding)
    random_bytes = secrets.token_bytes(length)
    verifier = base64.urlsafe_b64encode(random_bytes).decode("ascii").rstrip("=")

    # Ensure we have exactly the requested length
    return verifier[:length]


def generate_code_challenge(verifier: str, method: str = "S256") -> str:
    """
    Generate a code challenge from a code verifier.

    OAuth 2.1 only allows S256 method (SHA-256 hash, base64url encoded).
    """
    if method != "S256":
        raise ValueError("OAuth 2.1 requires code_challenge_method=S256")

    # SHA-256 hash of the verifier
    digest = hashlib.sha256(verifier.encode("ascii")).digest()

    # Base64url encode without padding
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    return challenge


def verify_code_challenge(
    verifier: str, challenge: str, method: str = "S256"
) -> bool:
    """
    Verify that a code verifier matches the code challenge.

    Returns True if the verifier is valid, False otherwise.
    """
    if method != "S256":
        raise ValueError("OAuth 2.1 requires code_challenge_method=S256")

    if not is_valid_verifier(verifier):
        return False

    expected_challenge = generate_code_challenge(verifier, method)
    return expected_challenge == challenge


def is_valid_verifier(verifier: str) -> bool:
    """
    Validate that a code verifier meets RFC 7636 requirements.

    Must be:
    - Between 43 and 128 characters
    - Only unreserved URI characters: [A-Z], [a-z], [0-9], "-", ".", "_", "~"
    """
    if not verifier:
        return False

    if len(verifier) < 43 or len(verifier) > 128:
        return False

    # RFC 7636 unreserved characters
    pattern = r"^[A-Za-z0-9\-._~]+$"
    return bool(re.match(pattern, verifier))


def is_valid_challenge(challenge: str) -> bool:
    """
    Validate that a code challenge is properly formatted.

    Must be base64url encoded without padding.
    """
    if not challenge:
        return False

    # S256 produces a 43-character base64url string (256 bits / 6 bits per char)
    if len(challenge) != 43:
        return False

    # Base64url characters only (no padding)
    pattern = r"^[A-Za-z0-9\-_]+$"
    return bool(re.match(pattern, challenge))
