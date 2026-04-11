#!/bin/bash
# Generate RSA key pair for JWT signing
# Run this script before starting the container if you want to pre-generate keys

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
KEYS_DIR="${PROJECT_ROOT}/keys"

echo "Generating RSA key pair for JWT signing..."

# Create keys directory if it doesn't exist
mkdir -p "$KEYS_DIR"

# Generate 2048-bit RSA private key
openssl genrsa -out "${KEYS_DIR}/private.pem" 2048

# Extract public key
openssl rsa -in "${KEYS_DIR}/private.pem" -pubout -out "${KEYS_DIR}/public.pem"

# Set restrictive permissions
chmod 600 "${KEYS_DIR}/private.pem"
chmod 644 "${KEYS_DIR}/public.pem"

echo "Keys generated successfully in ${KEYS_DIR}/"
echo "  - private.pem (keep this secret!)"
echo "  - public.pem"
