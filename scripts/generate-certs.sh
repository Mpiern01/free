#!/bin/bash
# ============================================================================
# TLS Certificate Generation Script - RFC Compliant
# ============================================================================
# Generates certificates for all POC services following RFC recommendations:
#
# RFC References:
# - RFC 6614: RADIUS over TLS (RadSec) - Port 2083/TCP
#   https://datatracker.ietf.org/doc/html/rfc6614
# - RFC 8907 + draft-ietf-opsawg-tacacs-tls13: TACACS+ over TLS 1.3
#   https://datatracker.ietf.org/doc/html/rfc8907
#   https://datatracker.ietf.org/doc/draft-ietf-opsawg-tacacs-tls13/
# - RFC 8446: TLS 1.3 for all services
#   https://datatracker.ietf.org/doc/html/rfc8446
# - RFC 5280: X.509 Certificate Profile
#   https://datatracker.ietf.org/doc/html/rfc5280
# - RFC 9525: Service Identity in TLS
#   https://datatracker.ietf.org/doc/html/rfc9525
# - NIST SP 800-57: Key Management (RSA 4096-bit)
#   https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
#
# FOR PRODUCTION: Use proper CA-signed certificates from a trusted CA
# ============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/../certs"
DAYS_VALID=365
KEY_SIZE=4096  # RSA 4096-bit per NIST SP 800-57

echo "============================================================================"
echo "   RFC-Compliant TLS Certificate Generation"
echo "============================================================================"
echo ""
echo "⚠️  WARNING: These are self-signed certificates for POC only!"
echo "   For production, use CA-signed certificates from a trusted CA."
echo ""
echo "📋 RFC Compliance:"
echo "   - RFC 6614: RADIUS/TLS (RadSec) on port 2083/TCP"
echo "   - RFC 8907 + draft-ietf-opsawg-tacacs-tls13: TACACS+ TLS 1.3"
echo "   - RFC 8446: TLS 1.3 minimum"
echo "   - RFC 5280: X.509 Certificate Profile"
echo "   - RFC 9525: Service Identity in TLS"
echo ""

# Create certificate directory structure
mkdir -p "$CERT_DIR"/{ca,server,client,radius,tacacs,dh}

# ============================================================================
# 1. Generate Root CA (Certificate Authority)
# Per RFC 5280 - X.509 PKI Certificate Profile
# ============================================================================
echo "🔐 [1/7] Generating Root Certificate Authority (CA)..."

openssl genrsa -out "$CERT_DIR/ca/ca.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/ca/ca.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Authority
OU = Security Operations
CN = POC Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

openssl req -x509 -new -nodes \
    -key "$CERT_DIR/ca/ca.key" \
    -sha384 \
    -days $((DAYS_VALID * 3)) \
    -out "$CERT_DIR/ca/ca.crt" \
    -config "$CERT_DIR/ca/ca.cnf"

echo "   ✓ Root CA certificate generated (valid for $((DAYS_VALID * 3)) days)"

# ============================================================================
# 2. Generate RADIUS/TLS (RadSec) Server Certificate
# Per RFC 6614 - RADIUS over TLS
# Port: 2083/TCP (IANA assigned)
# ============================================================================
echo "🔐 [2/7] Generating RadSec Server Certificate (RFC 6614)..."

openssl genrsa -out "$CERT_DIR/radius/radsec-server.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/radius/radsec-server.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = RADIUS Services
CN = freeradius.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
# RFC 9525: Service Identity - DNS-ID preferred
DNS.1 = freeradius
DNS.2 = freeradius.auth-network
DNS.3 = localhost
DNS.4 = radius.local
# IP-ID for direct IP connections
IP.1 = 127.0.0.1
IP.2 = 172.28.0.10
EOF

openssl req -new \
    -key "$CERT_DIR/radius/radsec-server.key" \
    -out "$CERT_DIR/radius/radsec-server.csr" \
    -config "$CERT_DIR/radius/radsec-server.cnf"

cat > "$CERT_DIR/radius/radsec-server.ext" << EOF
authorityKeyIdentifier = keyid,issuer
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = freeradius
DNS.2 = freeradius.auth-network
DNS.3 = localhost
DNS.4 = radius.local
IP.1 = 127.0.0.1
IP.2 = 172.28.0.10
EOF

openssl x509 -req \
    -in "$CERT_DIR/radius/radsec-server.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/radius/radsec-server.crt" \
    -days $DAYS_VALID \
    -sha384 \
    -extfile "$CERT_DIR/radius/radsec-server.ext"

echo "   ✓ RadSec server certificate generated (Port 2083/TCP)"

# ============================================================================
# 3. Generate RadSec Client Certificate (for mTLS - RFC 6614 REQUIRED)
# RFC 6614 Section 2.3: Mutual TLS authentication is REQUIRED
# ============================================================================
echo "🔐 [3/7] Generating RadSec Client Certificate (mTLS - RFC 6614)..."

openssl genrsa -out "$CERT_DIR/radius/radsec-client.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/radius/radsec-client.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = RADIUS Clients
CN = go-app.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = go-app
DNS.2 = go-app.auth-network
DNS.3 = localhost
IP.1 = 127.0.0.1
IP.2 = 172.28.0.60
EOF

openssl req -new \
    -key "$CERT_DIR/radius/radsec-client.key" \
    -out "$CERT_DIR/radius/radsec-client.csr" \
    -config "$CERT_DIR/radius/radsec-client.cnf"

openssl x509 -req \
    -in "$CERT_DIR/radius/radsec-client.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/radius/radsec-client.crt" \
    -days $DAYS_VALID \
    -sha384

echo "   ✓ RadSec client certificate generated (mTLS required per RFC 6614)"

# ============================================================================
# 4. Generate TACACS+ TLS Server Certificate
# Per draft-ietf-opsawg-tacacs-tls13 - TACACS+ over TLS 1.3
# Port: 49/TCP (with TLS) or TBD (dedicated TLS port)
# ============================================================================
echo "🔐 [4/7] Generating TACACS+ TLS Server Certificate..."

openssl genrsa -out "$CERT_DIR/tacacs/tacacs-server.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/tacacs/tacacs-server.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = TACACS+ Services
CN = tacacs.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = tacacs
DNS.2 = tacacs.auth-network
DNS.3 = localhost
IP.1 = 127.0.0.1
IP.2 = 172.28.0.30
EOF

openssl req -new \
    -key "$CERT_DIR/tacacs/tacacs-server.key" \
    -out "$CERT_DIR/tacacs/tacacs-server.csr" \
    -config "$CERT_DIR/tacacs/tacacs-server.cnf"

openssl x509 -req \
    -in "$CERT_DIR/tacacs/tacacs-server.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/tacacs/tacacs-server.crt" \
    -days $DAYS_VALID \
    -sha384

echo "   ✓ TACACS+ TLS server certificate generated (Port 49/TCP with TLS)"

# ============================================================================
# 5. Generate Okta AAA Proxy Server Certificate
# HTTPS on port 8443 (internal) - TLS 1.2+ required
# ============================================================================
echo "🔐 [5/7] Generating Okta AAA Proxy Server Certificate..."

openssl genrsa -out "$CERT_DIR/server/aaa-proxy.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/server/aaa-proxy.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = AAA Proxy Services
CN = okta-aaa-proxy.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = okta-aaa-proxy
DNS.2 = okta-aaa-proxy.auth-network
DNS.3 = localhost
DNS.4 = aaa-proxy.local
IP.1 = 127.0.0.1
IP.2 = 172.28.0.40
EOF

openssl req -new \
    -key "$CERT_DIR/server/aaa-proxy.key" \
    -out "$CERT_DIR/server/aaa-proxy.csr" \
    -config "$CERT_DIR/server/aaa-proxy.cnf"

openssl x509 -req \
    -in "$CERT_DIR/server/aaa-proxy.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/server/aaa-proxy.crt" \
    -days $DAYS_VALID \
    -sha384

echo "   ✓ AAA Proxy server certificate generated (Port 8443/TCP)"

# ============================================================================
# 6. Generate Mock Okta Server Certificate
# HTTPS on port 443 (simulating real Okta) - TLS 1.2+ required
# ============================================================================
echo "🔐 [6/7] Generating Mock Okta Server Certificate..."

openssl genrsa -out "$CERT_DIR/server/mock-okta.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/server/mock-okta.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = Mock Okta Services
CN = mock-okta.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = mock-okta
DNS.2 = mock-okta.auth-network
DNS.3 = localhost
DNS.4 = okta.local
IP.1 = 127.0.0.1
IP.2 = 172.28.0.50
EOF

openssl req -new \
    -key "$CERT_DIR/server/mock-okta.key" \
    -out "$CERT_DIR/server/mock-okta.csr" \
    -config "$CERT_DIR/server/mock-okta.cnf"

openssl x509 -req \
    -in "$CERT_DIR/server/mock-okta.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/server/mock-okta.crt" \
    -days $DAYS_VALID \
    -sha384

echo "   ✓ Mock Okta server certificate generated (Port 443/TCP)"

# ============================================================================
# 7. Generate Go Application Server Certificate
# HTTPS on port 443 - TLS 1.2+ required
# ============================================================================
echo "🔐 [7/7] Generating Go Application Server Certificate..."

openssl genrsa -out "$CERT_DIR/server/go-app.key" $KEY_SIZE 2>/dev/null

cat > "$CERT_DIR/server/go-app.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = US
ST = California
L = San Francisco
O = POC Authentication Services
OU = Application Services
CN = go-app.auth-network

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = go-app
DNS.2 = go-app.auth-network
DNS.3 = localhost
DNS.4 = app.local
IP.1 = 127.0.0.1
IP.2 = 172.28.0.60
EOF

openssl req -new \
    -key "$CERT_DIR/server/go-app.key" \
    -out "$CERT_DIR/server/go-app.csr" \
    -config "$CERT_DIR/server/go-app.cnf"

openssl x509 -req \
    -in "$CERT_DIR/server/go-app.csr" \
    -CA "$CERT_DIR/ca/ca.crt" \
    -CAkey "$CERT_DIR/ca/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/server/go-app.crt" \
    -days $DAYS_VALID \
    -sha384

echo "   ✓ Go Application server certificate generated (Port 443/TCP)"

# ============================================================================
# Generate DH Parameters for Perfect Forward Secrecy
# ============================================================================
echo ""
echo "🔐 Generating DH parameters (this may take a moment)..."
# Generate 4096-bit DH params for RadSec (stronger security)
openssl dhparam -out "$CERT_DIR/dh/dh4096.pem" 4096 2>/dev/null
# Also create a symlink for backward compatibility
ln -sf "$CERT_DIR/dh/dh4096.pem" "$CERT_DIR/dhparam.pem"
echo "   ✓ DH parameters generated (4096-bit)"

# ============================================================================
# Create combined certificate chains
# ============================================================================
echo ""
echo "📦 Creating certificate chains..."

# RadSec server chain
cat "$CERT_DIR/radius/radsec-server.crt" "$CERT_DIR/ca/ca.crt" > "$CERT_DIR/radius/radsec-server-chain.crt"

# AAA Proxy chain
cat "$CERT_DIR/server/aaa-proxy.crt" "$CERT_DIR/ca/ca.crt" > "$CERT_DIR/server/aaa-proxy-chain.crt"

# Mock Okta chain
cat "$CERT_DIR/server/mock-okta.crt" "$CERT_DIR/ca/ca.crt" > "$CERT_DIR/server/mock-okta-chain.crt"

# Go App chain
cat "$CERT_DIR/server/go-app.crt" "$CERT_DIR/ca/ca.crt" > "$CERT_DIR/server/go-app-chain.crt"

echo "   ✓ Certificate chains created"

# ============================================================================
# Set Secure Permissions (CRITICAL for security)
# ============================================================================
echo ""
echo "🔒 Setting secure file permissions..."

# Private keys - owner read only (600)
find "$CERT_DIR" -name "*.key" -exec chmod 600 {} \;

# Certificates - world readable (644)
find "$CERT_DIR" -name "*.crt" -exec chmod 644 {} \;
find "$CERT_DIR" -name "*.pem" -exec chmod 644 {} \;

# Config files - owner read only
find "$CERT_DIR" -name "*.cnf" -exec chmod 600 {} \;
find "$CERT_DIR" -name "*.ext" -exec chmod 600 {} \;

echo "   ✓ Permissions set (keys: 600, certs: 644)"

# ============================================================================
# Verify Certificates
# ============================================================================
echo ""
echo "🔍 Verifying certificate chain..."

for cert in "$CERT_DIR"/radius/radsec-server.crt "$CERT_DIR"/server/aaa-proxy.crt "$CERT_DIR"/server/mock-okta.crt "$CERT_DIR"/server/go-app.crt; do
    if openssl verify -CAfile "$CERT_DIR/ca/ca.crt" "$cert" > /dev/null 2>&1; then
        echo "   ✓ $(basename "$cert"): Valid"
    else
        echo "   ✗ $(basename "$cert"): INVALID"
    fi
done

# ============================================================================
# Summary
# ============================================================================
echo ""
echo "============================================================================"
echo "   ✅ RFC-Compliant Certificates Generated Successfully"
echo "============================================================================"
echo ""
echo "📁 Certificate Directory: $CERT_DIR"
echo ""
echo "📋 Generated Certificates:"
echo ""
echo "   CA Certificate:"
echo "   └── ca/ca.crt                    (Root CA - distribute to all clients)"
echo ""
echo "   RadSec (RFC 6614) - Port 2083/TCP:"
echo "   ├── radius/radsec-server.crt     (FreeRADIUS server)"
echo "   ├── radius/radsec-server.key     (FreeRADIUS private key)"
echo "   └── radius/radsec-client.crt     (Client mTLS certificate)"
echo ""
echo "   TACACS+ TLS (draft-ietf-opsawg-tacacs-tls13) - Port 49/TCP:"
echo "   ├── tacacs/tacacs-server.crt     (TACACS+ server)"
echo "   └── tacacs/tacacs-server.key     (TACACS+ private key)"
echo ""
echo "   HTTPS Services:"
echo "   ├── server/aaa-proxy.crt         (AAA Proxy - Port 8443)"
echo "   ├── server/mock-okta.crt         (Mock Okta - Port 443)"
echo "   └── server/go-app.crt            (Go App - Port 443)"
echo ""
echo "🔐 Security Notes:"
echo "   - All keys are RSA 4096-bit (NIST SP 800-57 compliant)"
echo "   - SHA-384 signatures (stronger than SHA-256)"
echo "   - Private keys have 600 permissions"
echo "   - mTLS certificates for RadSec per RFC 6614"
echo ""
echo "⚠️  PRODUCTION REQUIREMENTS:"
echo "   1. Replace with CA-signed certificates"
echo "   2. Use Hardware Security Module (HSM) for private keys"
echo "   3. Implement certificate rotation (90-day recommended)"
echo "   4. Enable OCSP stapling for revocation checking"
echo "   5. Configure Certificate Transparency (CT) logging"
echo ""

