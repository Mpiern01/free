#!/bin/bash
# ============================================================================
# POC Shutdown Script
# ============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(dirname "$SCRIPT_DIR")"

cd "$POC_DIR"

echo "Stopping Okta-RADIUS POC..."
docker-compose down

echo ""
echo "POC stopped successfully."
echo ""
echo "To remove all images and volumes:"
echo "  docker-compose down -v --rmi all"

