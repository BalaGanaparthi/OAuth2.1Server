"""OAuth 2.1 Authorization Server - FastAPI Application."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from app.config import get_settings
from app.storage import get_storage
from app.routers import auth, clients, oauth, xaa

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events."""
    # Startup: Initialize storage (creates global instance)
    get_storage()
    yield
    # Shutdown: cleanup if needed


app = FastAPI(
    title="OAuth 2.1 Authorization Server",
    description="""
A production-ready OAuth 2.1 Authorization Server implementation with XAA support.

## Features
- **Authorization Code Grant** with PKCE (required in OAuth 2.1)
- **Client Credentials Grant** for machine-to-machine auth
- **Refresh Token Grant** with token rotation
- **Token Introspection** (RFC 7662)
- **Token Revocation** (RFC 7009)
- **Server Metadata** (RFC 8414)
- **XAA (Cross App Access)** - Token exchange with ID-JAG tokens

## XAA (Cross App Access)
Exchange ID-JAG tokens from allowed domains for local access tokens:
- Configure allowed domains that can send ID-JAG tokens
- Automatic JWKS fetching from domain's well-known endpoint
- Signature validation against remote domain's public keys
- Federated user creation for cross-app access

## OAuth 2.1 Compliance
This server implements OAuth 2.1 security requirements:
- PKCE is mandatory for authorization code flow (S256 only)
- No implicit grant
- No resource owner password credentials grant
- Refresh token rotation
- Bearer tokens in Authorization header only

## In-Memory Storage
This server uses in-memory storage with automatic TTL cleanup.
Tokens expire after 15 minutes by default.
    """,
    version="0.3.0",
    lifespan=lifespan,
)

# Include routers
app.include_router(oauth.router)
app.include_router(auth.router)
app.include_router(clients.router)
app.include_router(xaa.router)

# Templates for error pages
templates = Jinja2Templates(directory="app/templates")


@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    """Home page with server information."""
    return templates.TemplateResponse(
        "error.html",
        {
            "request": request,
            "error": "Welcome",
            "error_description": "OAuth 2.1 Authorization Server is running. Use the API endpoints for OAuth operations.",
        },
    )


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "version": "0.3.0"}


# Exception handlers


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Global exception handler for unhandled errors."""
    if settings.debug:
        return JSONResponse(
            status_code=500,
            content={
                "error": "server_error",
                "error_description": str(exc),
            },
        )
    return JSONResponse(
        status_code=500,
        content={
            "error": "server_error",
            "error_description": "An unexpected error occurred",
        },
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
    )
