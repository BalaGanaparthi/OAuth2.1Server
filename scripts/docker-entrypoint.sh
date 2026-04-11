#!/bin/bash
# Docker entrypoint script for OAuth 2.1 Server
# Handles initialization, key generation, and graceful startup

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Generate RSA keys if they don't exist
generate_keys() {
    local private_key="${JWT_PRIVATE_KEY_PATH:-/app/keys/private.pem}"
    local public_key="${JWT_PUBLIC_KEY_PATH:-/app/keys/public.pem}"
    local key_dir

    # Extract directory from path
    key_dir="$(dirname "$private_key")"

    if [ ! -f "$private_key" ] || [ ! -f "$public_key" ]; then
        log_info "Generating RSA key pair for JWT signing..."
        log_info "Key directory: $key_dir"

        # Create directory if it doesn't exist
        mkdir -p "$key_dir" 2>/dev/null || true

        # Check if we have write permissions
        if [ ! -w "$key_dir" ]; then
            log_error "Cannot write to key directory: $key_dir"
            log_error "Please mount a writable volume or pre-generate keys"
            exit 1
        fi

        # Generate 2048-bit RSA key pair
        openssl genrsa -out "$private_key" 2048 2>/dev/null
        openssl rsa -in "$private_key" -pubout -out "$public_key" 2>/dev/null

        # Set restrictive permissions
        chmod 400 "$private_key"
        chmod 444 "$public_key"

        log_info "RSA keys generated successfully"
    else
        log_info "Using existing RSA keys"
    fi
}

# Validate required environment variables
validate_env() {
    local required_vars=("DATABASE_URL" "SECRET_KEY")
    local missing=()

    for var in "${required_vars[@]}"; do
        if [ -z "${!var}" ]; then
            missing+=("$var")
        fi
    done

    if [ ${#missing[@]} -ne 0 ]; then
        log_error "Missing required environment variables: ${missing[*]}"
        exit 1
    fi

    # Warn about default secret key
    if [ "$SECRET_KEY" = "change-this-in-production" ]; then
        log_warn "Using default SECRET_KEY - change this in production!"
    fi
}

# Initialize database
init_database() {
    log_info "Initializing database..."

    # The database will be created automatically by SQLAlchemy on first run
    # Run Alembic migrations if available
    if [ -f "alembic.ini" ]; then
        log_info "Running database migrations..."
        python -m alembic upgrade head 2>/dev/null || log_warn "No migrations to run"
    fi
}

# Wait for dependencies (if any)
wait_for_deps() {
    # Add any dependency checks here (e.g., external database)
    # Example for PostgreSQL:
    # while ! pg_isready -h $DB_HOST -p $DB_PORT -q; do
    #     log_info "Waiting for database..."
    #     sleep 2
    # done
    true
}

# Main entrypoint
main() {
    log_info "Starting OAuth 2.1 Server initialization..."

    # Run initialization steps
    validate_env
    wait_for_deps
    generate_keys
    init_database

    log_info "Initialization complete, starting server..."

    # Execute the main command
    exec "$@"
}

# Run main function with all arguments
main "$@"
