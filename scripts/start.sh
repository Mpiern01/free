#!/bin/bash
# ============================================================================
# POC Startup Script
# Builds and starts all services for the Okta-RADIUS POC
# RFC-Compliant with TLS on all services
# ============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(dirname "$SCRIPT_DIR")"

cd "$POC_DIR"

echo "============================================"
echo "   Starting Okta-RADIUS POC (Secure)      "
echo "============================================"
echo ""

# Check Docker is running
if ! docker info > /dev/null 2>&1; then
    echo "ERROR: Docker is not running. Please start Docker first."
    exit 1
fi

# Generate certificates if they don't exist
if [ ! -f "$POC_DIR/certs/ca/ca.crt" ]; then
    echo "🔐 Generating TLS certificates..."
    "$SCRIPT_DIR/generate-certs.sh"
    echo ""
else
    echo "✓ TLS certificates already exist"
fi

# Build and start services
echo ""
echo "Building Docker images..."
docker-compose build --parallel

echo ""
echo "Starting services..."
docker-compose up -d

echo ""
echo "Waiting for services to be healthy..."
sleep 15

# Check service health
echo ""
echo "Checking service status..."
docker-compose ps

echo ""
echo "============================================"
echo "   POC Started Successfully! (TLS Enabled)"
echo "============================================"
echo ""
echo "🔒 Secure Services (RFC-Compliant):"
echo "  • Web Application:    https://localhost:8082  (TLS 1.2+)"
echo "  • Mock Okta:          https://localhost:443   (TLS 1.2+)"
echo "  • AAA Proxy:          https://localhost:8443  (TLS 1.2+)"
echo "  • FreeRADIUS RadSec:  localhost:2083/tcp      (RFC 6614)"
echo "  • FreeRADIUS Legacy:  localhost:1812/udp      (fallback)"
echo "  • TACACS+:            localhost:49/tcp        (TLS 1.3)"
echo ""
echo "📋 Test credentials:"
echo "  • admin@example.com     / SecureAdmin123!  (NetAdmin)"
echo "  • operator@example.com  / SecureOps456!    (ReadOnly)"
echo "  • developer@example.com / SecureDev789!    (Developer)"
echo ""
echo "⚠️  Note: Accept the self-signed certificate warning in your browser"
echo ""
echo "To run tests:"
echo "  ./scripts/test-auth.sh"
echo ""
echo "To view logs:"
echo "  docker-compose logs -f"
echo ""
echo "To stop:"
echo "  docker-compose down"

