#!/bin/bash
# FreeRADIUS Health Check Script
# ============================================================================
# This script checks if FreeRADIUS is running and responding to requests
# ============================================================================

set -e

# Check if the freeradius process is running
if ! pgrep -x "freeradius" > /dev/null; then
    echo "UNHEALTHY: FreeRADIUS process not running"
    exit 1
fi

# Check if the RADIUS port is listening
if ! netstat -uln | grep -q ":1812"; then
    echo "UNHEALTHY: RADIUS port 1812 not listening"
    exit 1
fi

# Check if the accounting port is listening
if ! netstat -uln | grep -q ":1813"; then
    echo "UNHEALTHY: Accounting port 1813 not listening"
    exit 1
fi

echo "HEALTHY: FreeRADIUS is running"
exit 0

