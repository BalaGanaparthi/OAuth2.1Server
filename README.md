# OAuth 2.1 Authorization Server

A production-ready OAuth 2.1 Authorization Server with XAA (Cross App Access) support for ID-JAG token exchange.

## Features

- **OAuth 2.1 Compliant**: PKCE required, no implicit grant, refresh token rotation
- **Authorization Code Grant** with PKCE (S256)
- **Client Credentials Grant** for machine-to-machine auth
- **Refresh Token Grant** with automatic rotation
- **XAA (Cross App Access)**: Exchange ID-JAG tokens from trusted domains
- **Token Introspection** (RFC 7662)
- **Token Revocation** (RFC 7009)
- **Server Metadata** (RFC 8414)

## Quick Start

### Prerequisites

- Docker and Docker Compose
- Or Python 3.11+

### Using Docker (Recommended)

```bash
# Clone and navigate to project
cd OAuth2.1Server

# Generate RSA keys for JWT signing
./scripts/generate-keys.sh

# Start the server
docker-compose up -d

# View logs
docker-compose logs -f

# Stop the server
docker-compose down
```

### Using Python Directly

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Generate RSA keys
./scripts/generate-keys.sh

# Copy and configure environment
cp .env.example .env

# Start the server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## Server Commands

### Start Server

```bash
# Docker
docker-compose up -d

# Docker (with rebuild)
docker-compose up -d --build

# Python
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Stop Server

```bash
# Docker
docker-compose down

# Docker (remove volumes too)
docker-compose down -v
```

### View Logs

```bash
# Docker
docker-compose logs -f oauth-server

# Docker (last 100 lines)
docker-compose logs --tail=100 oauth-server
```

### Restart Server

```bash
docker-compose restart oauth-server
```

## Configuration

### Environment Variables

Create a `.env` file or set environment variables:

```bash
# Database
DATABASE_URL=sqlite:///./oauth.db

# Security (CHANGE IN PRODUCTION)
SECRET_KEY=your-secure-random-string-here

# JWT Configuration
JWT_ALGORITHM=RS256
JWT_PRIVATE_KEY_PATH=./keys/private.pem
JWT_PUBLIC_KEY_PATH=./keys/public.pem

# Token Lifetimes
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
AUTHORIZATION_CODE_EXPIRE_MINUTES=10

# Server
ISSUER=https://your-domain.com
DEBUG=false

# XAA Configuration
XAA_AUDIENCE=https://your-api.example.com
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Health check |
| `/authorize` | GET | Authorization endpoint |
| `/token` | POST | Token endpoint |
| `/revoke` | POST | Token revocation |
| `/introspect` | POST | Token introspection |
| `/.well-known/oauth-authorization-server` | GET | Server metadata |
| `/clients` | POST | Register OAuth client |
| `/xaa/domains` | POST | Add trusted domain |
| `/xaa/token` | POST | XAA token exchange |

API Documentation: `http://localhost:8000/docs`

---

## Configuring Trusted Domains (XAA)

XAA (Cross App Access) allows exchanging ID-JAG tokens from trusted identity providers for local access tokens.

### 1. Register a Trusted Domain

```bash
curl -X POST http://localhost:8000/xaa/domains \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "https://your-idp.oktapreview.com",
    "name": "Okta Preview",
    "description": "Corporate identity provider",
    "max_token_age_seconds": 300,
    "require_sub": true,
    "require_email": false
  }'
```

**Response:**
```json
{
  "id": 1,
  "domain": "https://your-idp.oktapreview.com",
  "name": "Okta Preview",
  "is_active": true,
  "jwks_status": "none",
  "effective_jwks_uri": "https://your-idp.oktapreview.com/.well-known/jwks.json"
}
```

### 2. List Trusted Domains

```bash
curl http://localhost:8000/xaa/domains
```

### 3. Update a Domain

```bash
curl -X PATCH http://localhost:8000/xaa/domains/1 \
  -H "Content-Type: application/json" \
  -d '{
    "allowed_audiences": "https://your-api.com",
    "max_token_age_seconds": 600
  }'
```

### 4. Refresh JWKS Cache

```bash
curl -X POST http://localhost:8000/xaa/domains/1/refresh-jwks
```

### 5. Delete a Domain

```bash
curl -X DELETE http://localhost:8000/xaa/domains/1
```

### 6. Exchange ID-JAG Token

```bash
curl -X POST http://localhost:8000/xaa/token \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=eyJraWQiOi..." \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:id_token" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "scope=read write"
```

### Token Claim Mapping

| ID-JAG Claim | Access Token Claim |
|--------------|-------------------|
| `client_id` | `cid` |
| `sub` | `uid` |
| `iss` | `id_jag_iss` |
| `scope` | `scp` (array) |
| *(config)* | `aud` = `XAA_AUDIENCE` |

---

## Deploying to Railway.com

### Prerequisites

1. [Railway CLI](https://docs.railway.app/develop/cli) installed
2. Railway account

### Step 1: Install Railway CLI

```bash
# macOS
brew install railway

# npm
npm install -g @railway/cli

# Login
railway login
```

### Step 2: Initialize Project

```bash
cd OAuth2.1Server

# Create new Railway project
railway init
```

### Step 3: Create railway.json

Create `railway.json` in the project root:

```json
{
  "$schema": "https://railway.app/railway.schema.json",
  "build": {
    "builder": "DOCKERFILE",
    "dockerfilePath": "Dockerfile"
  },
  "deploy": {
    "startCommand": "gunicorn app.main:app --bind 0.0.0.0:$PORT --workers 2 --worker-class uvicorn.workers.UvicornWorker",
    "healthcheckPath": "/health",
    "healthcheckTimeout": 30,
    "restartPolicyType": "ON_FAILURE",
    "restartPolicyMaxRetries": 3
  }
}
```

### Step 4: Configure Environment Variables

```bash
# Set required environment variables
railway variables set SECRET_KEY="$(openssl rand -base64 32)"
railway variables set DATABASE_URL="sqlite:////app/data/oauth.db"
railway variables set JWT_ALGORITHM="RS256"
railway variables set JWT_PRIVATE_KEY_PATH="/app/keys/private.pem"
railway variables set JWT_PUBLIC_KEY_PATH="/app/keys/public.pem"
railway variables set ACCESS_TOKEN_EXPIRE_MINUTES="15"
railway variables set REFRESH_TOKEN_EXPIRE_DAYS="7"
railway variables set DEBUG="false"
railway variables set XAA_AUDIENCE="https://your-api.example.com"

# Set ISSUER to your Railway domain (after first deploy)
railway variables set ISSUER="https://your-app.up.railway.app"
```

### Step 5: Add RSA Keys as Secrets

Generate and add RSA keys:

```bash
# Generate keys locally
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem

# Add as environment variables (base64 encoded)
railway variables set JWT_PRIVATE_KEY="$(cat private.pem | base64)"
railway variables set JWT_PUBLIC_KEY="$(cat public.pem | base64)"
```

Update `app/config.py` to handle base64-encoded keys from environment:

```python
import base64
import os

@property
def private_key(self) -> str:
    # Check for base64-encoded key in environment
    key_b64 = os.environ.get("JWT_PRIVATE_KEY")
    if key_b64:
        return base64.b64decode(key_b64).decode("utf-8")
    # Fall back to file
    return self.jwt_private_key_path.read_text()
```

### Step 6: Add Persistent Volume (Optional)

For SQLite persistence, add a volume in Railway dashboard:
1. Go to your service → Settings → Volumes
2. Add volume mounted at `/app/data`

Or use Railway's PostgreSQL:
```bash
railway add postgresql
railway variables set DATABASE_URL="$DATABASE_URL"
```

### Step 7: Deploy

```bash
# Deploy to Railway
railway up

# Or link to GitHub for auto-deploy
railway link
```

### Step 8: Get Your Domain

```bash
# Generate a domain
railway domain

# Your app will be available at:
# https://your-app.up.railway.app
```

### Step 9: Update ISSUER

After deployment, update the ISSUER to match your Railway domain:

```bash
railway variables set ISSUER="https://your-app.up.railway.app"
railway up
```

### Railway Dashboard Configuration

1. **Service Settings:**
   - Enable health checks: `/health`
   - Set restart policy: On Failure

2. **Networking:**
   - Generate public domain
   - Enable HTTPS (automatic)

3. **Volumes (for SQLite):**
   - Mount path: `/app/data`
   - Size: 1GB (adjust as needed)

### Verify Deployment

```bash
# Check health
curl https://your-app.up.railway.app/health

# Check server metadata
curl https://your-app.up.railway.app/.well-known/oauth-authorization-server
```

---

## Production Checklist

- [ ] Generate strong `SECRET_KEY`
- [ ] Generate RSA key pair for JWT signing
- [ ] Set `DEBUG=false`
- [ ] Configure proper `ISSUER` URL
- [ ] Set up persistent storage for database
- [ ] Configure trusted domains for XAA
- [ ] Set `XAA_AUDIENCE` for token exchange
- [ ] Enable HTTPS (automatic on Railway)
- [ ] Set up monitoring and logging

---

## Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=app --cov-report=html
```

## License

MIT License
