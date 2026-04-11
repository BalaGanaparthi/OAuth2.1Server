# OAuth 2.1 Server - Hardened Docker Image
# Multi-stage build for minimal attack surface

# =============================================================================
# Stage 1: Builder - Install dependencies and build wheels
# =============================================================================
FROM python:3.12-slim-bookworm AS builder

# Prevent Python from writing pyc files and buffering stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy only requirements first for better caching
COPY requirements.txt .

# Create wheels for all dependencies
RUN pip wheel --no-cache-dir --wheel-dir /build/wheels -r requirements.txt


# =============================================================================
# Stage 2: Runtime - Minimal production image
# =============================================================================
FROM python:3.12-slim-bookworm AS runtime

# Labels for container metadata
LABEL org.opencontainers.image.title="OAuth 2.1 Server" \
      org.opencontainers.image.description="Production-ready OAuth 2.1 Authorization Server" \
      org.opencontainers.image.vendor="OAuth2.1 Server" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT"

# Security: Run as non-root user
# Create app user and group with specific UID/GID
ARG APP_USER=appuser
ARG APP_UID=1000
ARG APP_GID=1000

RUN groupadd --gid ${APP_GID} ${APP_USER} \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --shell /bin/false --create-home ${APP_USER}

# Environment configuration
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    # Security: Disable pip cache and version check
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    # App configuration
    APP_HOME=/app \
    # Default to production settings
    DEBUG=false

WORKDIR ${APP_HOME}

# Install runtime dependencies only (no build tools)
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Required for health checks
    curl \
    # CA certificates for HTTPS
    ca-certificates \
    # Timezone data
    tzdata \
    # OpenSSL for key generation
    openssl \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean \
    && apt-get autoremove -y

# Copy wheels from builder and install
COPY --from=builder /build/wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/* \
    && rm -rf /wheels

# Create necessary directories with proper permissions
RUN mkdir -p ${APP_HOME}/keys ${APP_HOME}/data \
    && chown -R ${APP_USER}:${APP_USER} ${APP_HOME}

# Copy application code
COPY --chown=${APP_USER}:${APP_USER} app/ ${APP_HOME}/app/
COPY --chown=${APP_USER}:${APP_USER} alembic/ ${APP_HOME}/alembic/
COPY --chown=${APP_USER}:${APP_USER} alembic.ini ${APP_HOME}/

# Copy entrypoint script
COPY --chown=${APP_USER}:${APP_USER} scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Security: Set restrictive file permissions
RUN chmod -R 550 ${APP_HOME}/app \
    && chmod -R 550 ${APP_HOME}/alembic \
    && chmod 440 ${APP_HOME}/alembic.ini \
    && chmod 550 /usr/local/bin/docker-entrypoint.sh \
    # Keys directory needs write access for key generation
    && chmod 750 ${APP_HOME}/keys \
    # Data directory for SQLite database
    && chmod 750 ${APP_HOME}/data

# Switch to non-root user
USER ${APP_USER}

# Expose application port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl --fail http://localhost:8000/health || exit 1

# Entrypoint for initialization
ENTRYPOINT ["docker-entrypoint.sh"]

# Default command - use gunicorn with uvicorn workers for production
CMD ["gunicorn", "app.main:app", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "2", \
     "--worker-class", "uvicorn.workers.UvicornWorker", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "--capture-output"]
