# ============================================================================
# Okta-FreeRADIUS POC - Makefile
# ============================================================================
# Comprehensive automation for building, testing, and managing the POC
# RFC-Compliant: RadSec (RFC 6614), TACACS+ TLS (RFC 8907), BCP 195
# ============================================================================

.PHONY: all help setup build start stop restart logs clean test test-unit test-integration \
        certs certs-clean status health shell-radius shell-okta shell-proxy shell-app \
        lint fmt verify docs

# Default target
all: help

# ============================================================================
# HELP
# ============================================================================
help:
	@echo "============================================================================"
	@echo "   Okta-FreeRADIUS POC - Makefile Commands"
	@echo "============================================================================"
	@echo ""
	@echo "🚀 QUICK START:"
	@echo "   make setup          - Complete first-time setup (certs + build + start)"
	@echo "   make start          - Start all services"
	@echo "   make stop           - Stop all services"
	@echo "   make test           - Run all tests"
	@echo ""
	@echo "📦 BUILD COMMANDS:"
	@echo "   make build          - Build all Docker images"
	@echo "   make build-no-cache - Build without Docker cache"
	@echo "   make rebuild        - Stop, clean, and rebuild everything"
	@echo ""
	@echo "🔐 CERTIFICATE COMMANDS:"
	@echo "   make certs          - Generate TLS certificates"
	@echo "   make certs-clean    - Remove all certificates"
	@echo "   make certs-regen    - Regenerate certificates"
	@echo ""
	@echo "🧪 TEST COMMANDS:"
	@echo "   make test           - Run all tests (unit + integration)"
	@echo "   make test-unit      - Run unit tests only"
	@echo "   make test-integration - Run integration tests"
	@echo "   make test-auth      - Run authentication tests"
	@echo ""
	@echo "📊 STATUS & LOGS:"
	@echo "   make status         - Show service status"
	@echo "   make health         - Check service health"
	@echo "   make logs           - Follow all service logs"
	@echo "   make logs-radius    - Follow FreeRADIUS logs"
	@echo "   make logs-okta      - Follow Mock Okta logs"
	@echo "   make logs-proxy     - Follow AAA Proxy logs"
	@echo ""
	@echo "🐚 SHELL ACCESS:"
	@echo "   make shell-radius   - Shell into FreeRADIUS container"
	@echo "   make shell-okta     - Shell into Mock Okta container"
	@echo "   make shell-proxy    - Shell into AAA Proxy container"
	@echo "   make shell-app      - Shell into Go App container"
	@echo ""
	@echo "🧹 CLEANUP:"
	@echo "   make clean          - Stop and remove containers"
	@echo "   make clean-all      - Remove containers, images, volumes, certs"
	@echo ""
	@echo "📚 DOCUMENTATION:"
	@echo "   make docs           - Open documentation"
	@echo "   make verify         - Verify configuration files"
	@echo ""

# ============================================================================
# SETUP & BUILD
# ============================================================================
setup: certs build start health
	@echo ""
	@echo "✅ Setup complete! Access the web app at: https://localhost:8082"
	@echo "   (Accept the self-signed certificate warning)"

build:
	@echo "📦 Building Docker images..."
	docker-compose build --parallel

build-no-cache:
	@echo "📦 Building Docker images (no cache)..."
	docker-compose build --no-cache --parallel

rebuild: stop clean build start
	@echo "✅ Rebuild complete!"

# ============================================================================
# SERVICE MANAGEMENT
# ============================================================================
start:
	@echo "🚀 Starting services..."
	@./scripts/start.sh

stop:
	@echo "🛑 Stopping services..."
	docker-compose down

restart: stop start
	@echo "✅ Services restarted!"

# ============================================================================
# CERTIFICATES
# ============================================================================
certs:
	@echo "🔐 Generating TLS certificates..."
	@./scripts/generate-certs.sh

certs-clean:
	@echo "🗑️  Removing certificates..."
	rm -rf certs/

certs-regen: certs-clean certs
	@echo "✅ Certificates regenerated!"

# ============================================================================
# TESTING
# ============================================================================
test: test-unit test-auth
	@echo "✅ All tests completed!"

test-unit:
	@echo "🧪 Running unit tests..."
	@./scripts/run-unit-tests.sh

test-integration:
	@echo "🧪 Running integration tests..."
	cd tests && go test -v ./...

test-auth:
	@echo "🧪 Running authentication tests..."
	@./scripts/test-auth.sh

# ============================================================================
# STATUS & MONITORING
# ============================================================================
status:
	@echo "📊 Service Status:"
	@docker-compose ps

health:
	@echo "🏥 Checking service health..."
	@echo ""
	@echo "Mock Okta (HTTPS 443):"
	@curl -sk https://localhost:443/health 2>/dev/null || echo "  ❌ Not responding"
	@echo ""
	@echo "AAA Proxy (HTTPS 8443):"
	@curl -sk https://localhost:8443/health 2>/dev/null || echo "  ❌ Not responding"
	@echo ""
	@echo "Go App (HTTPS 8082):"
	@curl -sk https://localhost:8082/api/health 2>/dev/null || echo "  ❌ Not responding"
	@echo ""

logs:
	docker-compose logs -f

logs-radius:
	docker-compose logs -f freeradius

logs-okta:
	docker-compose logs -f mock-okta

logs-proxy:
	docker-compose logs -f okta-aaa-proxy

logs-app:
	docker-compose logs -f go-app

# ============================================================================
# SHELL ACCESS
# ============================================================================
shell-radius:
	docker exec -it freeradius /bin/bash

shell-okta:
	docker exec -it mock-okta /bin/sh

shell-proxy:
	docker exec -it okta-aaa-proxy /bin/sh

shell-app:
	docker exec -it go-app /bin/sh

# ============================================================================
# CLEANUP
# ============================================================================
clean:
	@echo "🧹 Cleaning up containers..."
	docker-compose down -v

clean-all: clean certs-clean
	@echo "🧹 Removing all images..."
	docker-compose down -v --rmi all
	@echo "✅ Full cleanup complete!"

# ============================================================================
# VERIFICATION & DOCUMENTATION
# ============================================================================
verify:
	@echo "🔍 Verifying configuration..."
	@echo ""
	@echo "Checking Docker Compose syntax..."
	@docker-compose config --quiet && echo "  ✅ docker-compose.yml is valid"
	@echo ""
	@echo "Checking certificate files..."
	@if [ -f certs/ca/ca.crt ]; then echo "  ✅ CA certificate exists"; else echo "  ❌ CA certificate missing (run: make certs)"; fi
	@if [ -f certs/radius/radsec-server.crt ]; then echo "  ✅ RadSec server cert exists"; else echo "  ❌ RadSec server cert missing"; fi
	@if [ -f certs/radius/radsec-client.crt ]; then echo "  ✅ RadSec client cert exists"; else echo "  ❌ RadSec client cert missing"; fi
	@echo ""
	@echo "Checking Go modules..."
	@cd mock-okta && go mod verify 2>/dev/null && echo "  ✅ mock-okta modules OK" || echo "  ⚠️  mock-okta modules need update"
	@cd okta-aaa-proxy && go mod verify 2>/dev/null && echo "  ✅ okta-aaa-proxy modules OK" || echo "  ⚠️  okta-aaa-proxy modules need update"
	@cd go-app && go mod verify 2>/dev/null && echo "  ✅ go-app modules OK" || echo "  ⚠️  go-app modules need update"

docs:
	@echo "📚 Opening documentation..."
	@if command -v open &> /dev/null; then \
		open docs/ENGINEER_GUIDE.md; \
	elif command -v xdg-open &> /dev/null; then \
		xdg-open docs/ENGINEER_GUIDE.md; \
	else \
		echo "Please open docs/ENGINEER_GUIDE.md manually"; \
	fi

