"""Authentication router for user login/logout."""

from typing import Annotated, Optional

from fastapi import APIRouter, Cookie, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.schemas.user import UserCreate, UserResponse
from app.services import user_service
from app.utils.security import generate_csrf_token, get_expiry_time

router = APIRouter(prefix="/auth", tags=["authentication"])
templates = Jinja2Templates(directory="app/templates")

# Session cookie name
SESSION_COOKIE = "oauth_session"
CSRF_COOKIE = "csrf_token"


def get_current_user(
    db: Session = Depends(get_db),
    session: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE),
) -> Optional[User]:
    """Get the current logged-in user from session cookie."""
    if not session:
        return None

    try:
        # Session format: user_id:expiry_timestamp
        parts = session.split(":")
        if len(parts) != 2:
            return None

        user_id = int(parts[0])
        # Note: In production, use proper signed cookies or JWT sessions
        user = user_service.get_user_by_id(db, user_id)
        return user if user and user.is_active else None
    except (ValueError, IndexError):
        return None


CurrentUser = Annotated[Optional[User], Depends(get_current_user)]


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    next: Optional[str] = None,
    error: Optional[str] = None,
):
    """Render the login page."""
    csrf_token = generate_csrf_token()
    response = templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "next": next or "/",
            "error": error,
            "csrf_token": csrf_token,
        },
    )
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=True, samesite="strict")
    return response


@router.post("/login")
async def login(
    request: Request,
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form(default="/"),
    csrf_token: str = Form(...),
    stored_csrf: Optional[str] = Cookie(default=None, alias=CSRF_COOKIE),
    db: Session = Depends(get_db),
):
    """Process login form submission."""
    # Verify CSRF token
    if not stored_csrf or csrf_token != stored_csrf:
        raise HTTPException(status_code=403, detail="Invalid CSRF token")

    # Authenticate user
    user = user_service.authenticate_user(db, username, password)
    if not user:
        return RedirectResponse(
            f"/auth/login?error=Invalid+credentials&next={next}",
            status_code=303,
        )

    # Create session cookie
    # Note: In production, use proper signed sessions or JWT
    expiry = get_expiry_time(days=1)
    session_value = f"{user.id}:{int(expiry.timestamp())}"

    redirect = RedirectResponse(next, status_code=303)
    redirect.set_cookie(
        SESSION_COOKIE,
        session_value,
        httponly=True,
        samesite="lax",
        max_age=86400,  # 1 day
    )
    redirect.delete_cookie(CSRF_COOKIE)
    return redirect


@router.get("/logout")
async def logout(next: str = "/"):
    """Log out the current user."""
    response = RedirectResponse(next, status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


@router.post("/register", response_model=UserResponse)
async def register(
    user_data: UserCreate,
    db: Session = Depends(get_db),
):
    """Register a new user (API endpoint)."""
    # Check if username exists
    if user_service.get_user_by_username(db, user_data.username):
        raise HTTPException(status_code=400, detail="Username already registered")

    # Check if email exists
    if user_service.get_user_by_email(db, user_data.email):
        raise HTTPException(status_code=400, detail="Email already registered")

    user = user_service.create_user(db, user_data)
    return user


@router.get("/me", response_model=UserResponse)
async def get_me(
    current_user: CurrentUser,
):
    """Get the current logged-in user."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return current_user
