"""User service for authentication and user management."""

from typing import Optional

from app.storage import User, get_storage
from app.schemas.user import UserCreate, UserUpdate
from app.utils.security import hash_password, verify_password


def get_user_by_id(user_id: int) -> Optional[User]:
    """Get a user by ID."""
    storage = get_storage()
    return storage.get_user_by_id(user_id)


def get_user_by_username(username: str) -> Optional[User]:
    """Get a user by username."""
    storage = get_storage()
    return storage.get_user_by_username(username)


def get_user_by_email(email: str) -> Optional[User]:
    """Get a user by email."""
    storage = get_storage()
    return storage.get_user_by_email(email)


def create_user(user_data: UserCreate) -> User:
    """Create a new user."""
    storage = get_storage()
    hashed_pw = hash_password(user_data.password)
    return storage.create_user(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hashed_pw,
    )


def update_user(user: User, user_data: UserUpdate) -> User:
    """Update an existing user."""
    storage = get_storage()
    update_data = user_data.model_dump(exclude_unset=True)

    if "password" in update_data:
        user.hashed_password = hash_password(update_data.pop("password"))

    for field, value in update_data.items():
        if hasattr(user, field):
            setattr(user, field, value)

    return storage.update_user(user)


def delete_user(user: User) -> None:
    """Delete a user."""
    storage = get_storage()
    storage.delete_user(user.id)


def authenticate_user(username: str, password: str) -> Optional[User]:
    """Authenticate a user with username and password."""
    user = get_user_by_username(username)
    if not user:
        return None
    if not user.is_active:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def list_users(skip: int = 0, limit: int = 100, active_only: bool = True) -> list[User]:
    """List users with pagination."""
    storage = get_storage()
    return storage.list_users(skip=skip, limit=limit, active_only=active_only)
