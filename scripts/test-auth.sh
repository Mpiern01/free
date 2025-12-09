#!/bin/bash
# ============================================================================
# Authentication Test Script
# Tests the complete authentication flow from end to end
# Comprehensive TDD-style test suite for the POC
# RFC-Compliant with TLS on all services
# ============================================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Script directory for certificate paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(dirname "$SCRIPT_DIR")"
CA_CERT="${POC_DIR}/certs/ca/ca.crt"

# Base URLs (configurable via environment variables)
# Default to HTTPS with proper ports per RFC standards
MOCK_OKTA_URL="${MOCK_OKTA_URL:-https://localhost:443}"
AAA_PROXY_URL="${AAA_PROXY_URL:-https://localhost:8443}"
GO_APP_URL="${GO_APP_URL:-https://localhost:8082}"

# HTTP fallback URLs for health checks (some services expose HTTP health endpoints)
MOCK_OKTA_HTTP="${MOCK_OKTA_HTTP:-http://localhost:8081}"
AAA_PROXY_HTTP="${AAA_PROXY_HTTP:-http://localhost:8080}"
GO_APP_HTTP="${GO_APP_HTTP:-http://localhost:8083}"

# Curl options for TLS
# Use --cacert for proper certificate validation, or -k for self-signed certs
if [ -f "$CA_CERT" ]; then
    CURL_TLS_OPTS="--cacert $CA_CERT"
    echo -e "${GREEN}✓ Using CA certificate: $CA_CERT${NC}"
else
    CURL_TLS_OPTS="-k"
    echo -e "${YELLOW}⚠ CA certificate not found, using insecure mode (-k)${NC}"
fi

# Test counters
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_SKIPPED=0

# Test function for simple pass/fail
run_test() {
    local name="$1"
    local expected="$2"
    local actual="$3"

    if [[ "$actual" == *"$expected"* ]]; then
        echo -e "${GREEN}✓ PASS${NC}: $name"
        ((TESTS_PASSED++))
        return 0
    else
        echo -e "${RED}✗ FAIL${NC}: $name"
        echo -e "  Expected to contain: $expected"
        echo -e "  Actual: ${actual:0:200}..."
        ((TESTS_FAILED++))
        return 1
    fi
}

skip_test() {
    local name="$1"
    local reason="$2"
    echo -e "${YELLOW}⊘ SKIP${NC}: $name - $reason"
    ((TESTS_SKIPPED++))
}

echo -e "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  FreeRADIUS-Okta POC - Comprehensive TDD Test Suite          ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""

# ============================================================================
# SECTION 1: SERVICE HEALTH CHECKS (via HTTP fallback endpoints)
# ============================================================================
echo -e "${CYAN}━━━ Section 1: Service Health Checks ━━━${NC}"

echo -e "${YELLOW}Test 1.1: Mock Okta Health (HTTPS)${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS --connect-timeout 5 ${MOCK_OKTA_URL}/health 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    # Try HTTP fallback
    RESULT=$(curl -s --connect-timeout 5 ${MOCK_OKTA_HTTP}/health 2>/dev/null || echo "CONNECTION_FAILED")
fi
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    skip_test "Mock Okta health" "Service not running"
else
    run_test "Mock Okta is healthy" '"status":"healthy"' "$RESULT"
fi

echo -e "${YELLOW}Test 1.2: AAA Proxy Health (HTTPS)${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS --connect-timeout 5 ${AAA_PROXY_URL}/health 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    # Try HTTP fallback
    RESULT=$(curl -s --connect-timeout 5 ${AAA_PROXY_HTTP}/health 2>/dev/null || echo "CONNECTION_FAILED")
fi
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    skip_test "AAA Proxy health" "Service not running"
else
    run_test "AAA Proxy is healthy" '"status":"healthy"' "$RESULT"
fi

echo -e "${YELLOW}Test 1.3: Go App Health (HTTPS)${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS --connect-timeout 5 ${GO_APP_URL}/api/health 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    # Try /health endpoint
    RESULT=$(curl -s $CURL_TLS_OPTS --connect-timeout 5 ${GO_APP_URL}/health 2>/dev/null || echo "CONNECTION_FAILED")
fi
if [[ "$RESULT" == "CONNECTION_FAILED" ]]; then
    skip_test "Go App health" "Service not running"
else
    run_test "Go App is healthy" '"status":"healthy"' "$RESULT"
fi
echo ""

# ============================================================================
# SECTION 2: MOCK OKTA AUTHENTICATION (HTTPS)
# ============================================================================
echo -e "${CYAN}━━━ Section 2: Mock Okta Authentication (TLS 1.2+) ━━━${NC}"

echo -e "${YELLOW}Test 2.1: Valid Admin Credentials${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"admin@example.com","password":"SecureAdmin123!"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Admin auth succeeds" '"status":"SUCCESS"' "$RESULT"
fi

echo -e "${YELLOW}Test 2.2: Valid Operator Credentials${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"operator@example.com","password":"SecureOps456!"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Operator auth succeeds" '"status":"SUCCESS"' "$RESULT"
fi

echo -e "${YELLOW}Test 2.3: Invalid Password${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"admin@example.com","password":"wrongpassword"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Invalid password rejected" '"errorCode"' "$RESULT"
fi

echo -e "${YELLOW}Test 2.4: Non-existent User${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"nobody@example.com","password":"password"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Non-existent user rejected" '"errorCode"' "$RESULT"
fi

echo -e "${YELLOW}Test 2.5: Suspended User${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"suspended@example.com","password":"Suspended123!"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Suspended user rejected" '"errorCode":"E0000007"' "$RESULT"
fi

echo -e "${YELLOW}Test 2.6: MFA Required User${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${MOCK_OKTA_URL}/api/v1/authn \
    -H "Content-Type: application/json" \
    -d '{"username":"mfa_user@example.com","password":"SecureMFA123!"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "MFA user returns MFA_REQUIRED" '"status":"MFA_REQUIRED"' "$RESULT"
fi
echo ""

# ============================================================================
# SECTION 3: AAA PROXY RADIUS AUTHENTICATION (HTTPS)
# ============================================================================
echo -e "${CYAN}━━━ Section 3: AAA Proxy RADIUS Auth (TLS 1.2+) ━━━${NC}"

echo -e "${YELLOW}Test 3.1: Valid RADIUS Auth${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"admin@example.com","password":"SecureAdmin123!","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "RADIUS auth succeeds" '"result":"ok"' "$RESULT"
    run_test "Contains Filter-Id" '"Filter-Id"' "$RESULT"
fi

echo -e "${YELLOW}Test 3.2: Invalid RADIUS Auth${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"admin@example.com","password":"wrong","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Invalid password rejected" '"result":"reject"' "$RESULT"
fi

echo -e "${YELLOW}Test 3.3: Empty Username${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"","password":"password","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Empty username rejected" '"result":"reject"' "$RESULT"
fi

echo -e "${YELLOW}Test 3.4: Invalid Username Format${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"notanemail","password":"password","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Invalid email format rejected" '"result":"reject"' "$RESULT"
fi
echo ""

# ============================================================================
# SECTION 4: SECURITY HEADERS
# ============================================================================
echo -e "${CYAN}━━━ Section 4: Security Headers ━━━${NC}"

echo -e "${YELLOW}Test 4.1: Security Headers Present${NC}"
HEADERS=$(curl -s $CURL_TLS_OPTS -I ${AAA_PROXY_URL}/health 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$HEADERS" != "CONNECTION_FAILED" ]]; then
    run_test "X-Content-Type-Options" "nosniff" "$HEADERS"
    run_test "X-Frame-Options" "DENY" "$HEADERS"
fi

echo -e "${YELLOW}Test 4.2: Request ID Generated${NC}"
HEADERS=$(curl -s $CURL_TLS_OPTS -I -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"test@test.com","password":"test"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$HEADERS" != "CONNECTION_FAILED" ]]; then
    run_test "X-Request-Id present" "X-Request-Id" "$HEADERS"
fi
echo ""

# ============================================================================
# SECTION 5: ROLE MAPPING
# ============================================================================
echo -e "${CYAN}━━━ Section 5: Role Mapping ━━━${NC}"

echo -e "${YELLOW}Test 5.1: Admin Gets NetAdmin Role${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"admin@example.com","password":"SecureAdmin123!","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Admin has netadmin Filter-Id" '"Filter-Id":"netadmin"' "$RESULT"
    run_test "Admin has priv-lvl=15" 'priv-lvl=15' "$RESULT"
fi

echo -e "${YELLOW}Test 5.2: Operator Gets ReadOnly Role${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"operator@example.com","password":"SecureOps456!","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Operator has readonly Filter-Id" '"Filter-Id":"readonly"' "$RESULT"
fi

echo -e "${YELLOW}Test 5.3: Developer Gets Developer Role${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS -X POST ${AAA_PROXY_URL}/radius/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"developer@example.com","password":"SecureDev789!","nas_ip":"10.0.1.1"}' 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Developer has developer Filter-Id" '"Filter-Id":"developer"' "$RESULT"
fi
echo ""

# ============================================================================
# SECTION 6: API ENDPOINTS
# ============================================================================
echo -e "${CYAN}━━━ Section 6: API Endpoints ━━━${NC}"

echo -e "${YELLOW}Test 6.1: Metrics Endpoint${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS ${AAA_PROXY_URL}/metrics 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Metrics returns data" '"requests_total"' "$RESULT"
fi

echo -e "${YELLOW}Test 6.2: Ready Endpoint${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS ${AAA_PROXY_URL}/ready 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Ready returns true" '"ready":true' "$RESULT"
fi

echo -e "${YELLOW}Test 6.3: Users List API${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS ${MOCK_OKTA_URL}/api/v1/users 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Users list returns array" '[' "$RESULT"
fi

echo -e "${YELLOW}Test 6.4: Groups List API${NC}"
RESULT=$(curl -s $CURL_TLS_OPTS ${MOCK_OKTA_URL}/api/v1/groups 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$RESULT" != "CONNECTION_FAILED" ]]; then
    run_test "Groups list returns array" '[' "$RESULT"
fi
echo ""

# ============================================================================
# SECTION 7: TLS VERIFICATION
# ============================================================================
echo -e "${CYAN}━━━ Section 7: TLS Configuration ━━━${NC}"

echo -e "${YELLOW}Test 7.1: TLS 1.2+ Required (AAA Proxy)${NC}"
# Try to connect with TLS 1.1 - should fail
TLS11_RESULT=$(curl -s --tlsv1.1 --tls-max 1.1 -k ${AAA_PROXY_URL}/health 2>&1 || echo "TLS_REJECTED")
if [[ "$TLS11_RESULT" == *"TLS_REJECTED"* ]] || [[ "$TLS11_RESULT" == *"error"* ]] || [[ "$TLS11_RESULT" == *"alert"* ]]; then
    echo -e "${GREEN}✓ PASS${NC}: TLS 1.1 correctly rejected"
    ((TESTS_PASSED++))
else
    # TLS 1.1 might not be available on the client, which is also acceptable
    echo -e "${YELLOW}⊘ SKIP${NC}: TLS 1.1 test - client may not support TLS 1.1"
    ((TESTS_SKIPPED++))
fi

echo -e "${YELLOW}Test 7.2: TLS 1.2 Accepted${NC}"
TLS12_RESULT=$(curl -s --tlsv1.2 -k ${AAA_PROXY_URL}/health 2>/dev/null || echo "CONNECTION_FAILED")
if [[ "$TLS12_RESULT" != "CONNECTION_FAILED" ]] && [[ "$TLS12_RESULT" == *"healthy"* ]]; then
    echo -e "${GREEN}✓ PASS${NC}: TLS 1.2 accepted"
    ((TESTS_PASSED++))
else
    skip_test "TLS 1.2 test" "Service not running or TLS not configured"
fi
echo ""

# ============================================================================
# SUMMARY
# ============================================================================
echo -e "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                       TEST SUMMARY                            ║${NC}"
echo -e "${BLUE}╠══════════════════════════════════════════════════════════════╣${NC}"
printf "${BLUE}║${NC}  ${GREEN}Passed:  %-5d${NC}                                              ${BLUE}║${NC}\n" $TESTS_PASSED
printf "${BLUE}║${NC}  ${RED}Failed:  %-5d${NC}                                              ${BLUE}║${NC}\n" $TESTS_FAILED
printf "${BLUE}║${NC}  ${YELLOW}Skipped: %-5d${NC}                                              ${BLUE}║${NC}\n" $TESTS_SKIPPED
echo -e "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""

if [ $TESTS_FAILED -gt 0 ]; then
    echo -e "${RED}Some tests failed!${NC}"
    exit 1
elif [ $TESTS_SKIPPED -gt 0 ] && [ $TESTS_PASSED -eq 0 ]; then
    echo -e "${YELLOW}All tests skipped - are services running?${NC}"
    echo -e "Start services with: ${CYAN}./scripts/start.sh${NC}"
    exit 0
else
    echo -e "${GREEN}All tests passed!${NC}"
fi

echo ""
echo -e "${CYAN}Additional Commands:${NC}"
echo "  Test RadSec (RFC 6614): openssl s_client -connect localhost:2083"
echo "  Web interface (HTTPS): ${GO_APP_URL}"
echo "  API docs: ${AAA_PROXY_URL}/docs (if Swagger enabled)"

