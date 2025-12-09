#!/bin/bash
# ============================================================================
# Unit Test Runner Script
# Runs all Go unit tests across the POC services
# ============================================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(dirname "$SCRIPT_DIR")"

echo -e "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  FreeRADIUS-Okta POC - Unit Test Suite                        ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""

TOTAL_PASSED=0
TOTAL_FAILED=0

run_tests() {
    local service_name="$1"
    local service_dir="$2"
    
    echo -e "${CYAN}━━━ Testing: $service_name ━━━${NC}"
    
    if [ ! -d "$service_dir" ]; then
        echo -e "${YELLOW}⊘ SKIP${NC}: Directory not found: $service_dir"
        return
    fi
    
    cd "$service_dir"
    
    # Check if there are any test files
    if ! ls *_test.go 1> /dev/null 2>&1; then
        echo -e "${YELLOW}⊘ SKIP${NC}: No test files found"
        cd "$POC_DIR"
        return
    fi
    
    # Run tests with verbose output and coverage
    echo -e "${YELLOW}Running tests...${NC}"
    if go test -v -cover -race ./... 2>&1; then
        echo -e "${GREEN}✓ All tests passed for $service_name${NC}"
        ((TOTAL_PASSED++))
    else
        echo -e "${RED}✗ Some tests failed for $service_name${NC}"
        ((TOTAL_FAILED++))
    fi
    
    cd "$POC_DIR"
    echo ""
}

# Run tests for each service
run_tests "Mock Okta" "$POC_DIR/mock-okta"
run_tests "Okta AAA Proxy" "$POC_DIR/okta-aaa-proxy"
run_tests "Go Application" "$POC_DIR/go-app"
run_tests "Integration Tests" "$POC_DIR/tests"

# Summary
echo -e "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                    UNIT TEST SUMMARY                          ║${NC}"
echo -e "${BLUE}╠══════════════════════════════════════════════════════════════╣${NC}"
printf "${BLUE}║${NC}  ${GREEN}Services Passed: %-3d${NC}                                        ${BLUE}║${NC}\n" $TOTAL_PASSED
printf "${BLUE}║${NC}  ${RED}Services Failed: %-3d${NC}                                        ${BLUE}║${NC}\n" $TOTAL_FAILED
echo -e "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"

if [ $TOTAL_FAILED -gt 0 ]; then
    exit 1
fi

