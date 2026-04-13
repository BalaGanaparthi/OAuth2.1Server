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
    local required_vars=("SECRET_KEY")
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
    if [ "$SECRET_KEY" = "change-this-in-production" ] || [ "$SECRET_KEY" = "change-this-to-a-secure-random-string-in-production" ]; then
        log_warn "Using default SECRET_KEY - change this in production!"
    fi
}

# Main entrypoint
main() {
    log_info "Starting OAuth 2.1 Server initialization..."
    log_info "Using in-memory storage (tokens expire after 15 minutes)"

    # Run initialization steps
    validate_env
    generate_keys

    log_info "Initialization complete, starting server..."

    # If no arguments provided, start gunicorn with PORT from environment
    if [ $# -eq 0 ]; then
        local port="${PORT:-8000}"
        log_info "Starting gunicorn on port $port"
        exec gunicorn app.main:app \
            --bind "0.0.0.0:$port" \
            --workers 2 \
            --worker-class uvicorn.workers.UvicornWorker \
            --access-logfile - \
            --error-logfile -
    else
        # Execute the provided command
        exec "$@"
    fi
}

# Run main function with all arguments
main "$@"
