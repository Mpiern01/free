# Okta-FreeRADIUS POC - Complete Engineer Guide

## Table of Contents
1. [Architecture Overview](#architecture-overview)
2. [RFC Compliance](#rfc-compliance)
3. [Quick Start](#quick-start)
4. [Component Details](#component-details)
5. [Configuration Guide](#configuration-guide)
6. [Security Considerations](#security-considerations)
7. [Troubleshooting](#troubleshooting)
8. [Production Migration](#production-migration)
9. [Reference Links](#reference-links)

---

## Architecture Overview

### Bidirectional Authentication Flow (Secure - RFC Compliant)

All communication is **bidirectional** - each request receives a corresponding response:

```
┌─────────────┐                ┌──────────────┐                ┌────────────────┐                ┌───────────┐
│   User/     │                │  FreeRADIUS  │                │  Okta AAA      │                │   Okta    │
│   Device    │                │   Server     │                │    Proxy       │                │   (Mock)  │
│             │                │ (TCP 2083)   │                │  (TCP 8443)    │                │  (443)    │
│             │                │  RFC 6614    │                │                │                │           │
└──────┬──────┘                └───────┬──────┘                └───────┬────────┘                └─────┬─────┘
       │                               │                               │                               │
       │ ══════════ REQUEST FLOW (→) ══════════════════════════════════════════════════════════════════│
       │                               │                               │                               │
       │  1. Access-Request            │                               │                               │
       │  ────────────────────────────>│                               │                               │
       │  [User-Name, User-Password,   │                               │                               │
       │   NAS-IP-Address]             │                               │                               │
       │  Protocol: RadSec (TLS 1.2+)  │                               │                               │
       │                               │                               │                               │
       │                               │  2. POST /radius/auth         │                               │
       │                               │  ────────────────────────────>│                               │
       │                               │  {username, password, nas_ip} │                               │
       │                               │  Protocol: HTTPS (TLS 1.2+)   │                               │
       │                               │                               │                               │
       │                               │                               │  3. POST /api/v1/authn        │
       │                               │                               │  ────────────────────────────>│
       │                               │                               │  {username, password}         │
       │                               │                               │  Protocol: HTTPS (TLS 1.2+)   │
       │                               │                               │                               │
       │ ══════════ RESPONSE FLOW (←) ═════════════════════════════════════════════════════════════════│
       │                               │                               │                               │
       │                               │                               │  4. HTTP 200 OK               │
       │                               │                               │  <────────────────────────────│
       │                               │                               │  {status: "SUCCESS",          │
       │                               │                               │   sessionToken: "...",        │
       │                               │                               │   _embedded: {user, groups}}  │
       │                               │                               │                               │
       │                               │  5. HTTP 200 OK               │                               │
       │                               │  <────────────────────────────│                               │
       │                               │  {result: "accept",           │                               │
       │                               │   reply_attributes: {         │                               │
       │                               │     Service-Type: 6,          │                               │
       │                               │     Cisco-AVPair: "priv-lvl=15"│                              │
       │                               │   }}                          │                               │
       │                               │                               │                               │
       │  6. Access-Accept             │                               │                               │
       │  <────────────────────────────│                               │                               │
       │  [Service-Type=6,             │                               │                               │
       │   Reply-Message="Welcome",    │                               │                               │
       │   Cisco-AVPair="priv-lvl=15"] │                               │                               │
       │  Protocol: RadSec (TLS 1.2+)  │                               │                               │
       │                               │                               │                               │
       ▼                               ▼                               ▼                               ▼
```

### Network Device to TACACS+ (Bidirectional)

```
┌─────────────────┐                                          ┌────────────────┐
│  Network Device │                                          │   TACACS+      │
│  (Cisco/Juniper)│                                          │   (TCP 49)     │
└────────┬────────┘                                          └───────┬────────┘
         │                                                           │
         │  1. AUTHEN START ─────────────────────────────────────────>
         │     [user, data, port, rem_addr]
         │     Protocol: TACACS+ over TLS 1.3 (RFC 8907)
         │
         │  2. AUTHEN REPLY <─────────────────────────────────────────
         │     [status=GETPASS, server_msg="Password:"]
         │
         │  3. AUTHEN CONTINUE ───────────────────────────────────────>
         │     [user_msg=password]
         │
         │  4. AUTHEN REPLY <─────────────────────────────────────────
         │     [status=PASS/FAIL, server_msg, data]
         │
         ▼                                                           ▼
```

### Components (RFC-Compliant Secure Ports)
| Component | Port | Protocol | RFC/Standard | Purpose |
|-----------|------|----------|--------------|---------|
| Mock Okta | 443/TCP | HTTPS (TLS 1.2+) | Okta TLS Requirements | Simulates Okta SaaS |
| AAA Proxy | 8443/TCP | HTTPS (TLS 1.2+) | BCP 195 | Bridges FreeRADIUS to Okta |
| FreeRADIUS | 2083/TCP | RadSec (TLS 1.2+) | RFC 6614 | RADIUS over TLS |
| FreeRADIUS | 1812/UDP | RADIUS (legacy) | RFC 2865 | Legacy fallback |
| Go App | 443/TCP | HTTPS (TLS 1.2+) | BCP 195 | Demo web application |
| TACACS+ | 49/TCP | TACACS+ (TLS 1.3) | RFC 8907 + draft | Device administration |

### Bidirectional Protocol Summary

| Connection | Request (→) | Response (←) | Port | TLS |
|------------|-------------|--------------|------|-----|
| User → Go App | `POST /login` {credentials} | `200 OK` + Set-Cookie | 8082/TCP | 1.2+ |
| Go App → FreeRADIUS | `Access-Request` [User-Name, User-Password] | `Access-Accept/Reject` [Attributes] | 2083/TCP | 1.2+ mTLS |
| FreeRADIUS → AAA Proxy | `POST /radius/auth` {user, pass, nas_ip} | `200 OK` {result, reply_attributes} | 8443/TCP | 1.2+ |
| AAA Proxy → Okta | `POST /api/v1/authn` {username, password} | `200 OK` {status, sessionToken, _embedded} | 443/TCP | 1.2+ |
| Device → FreeRADIUS | `Access-Request` [credentials + NAS info] | `Access-Accept` [VSAs, Service-Type] | 2083/TCP | 1.2+ mTLS |
| Device → TACACS+ | `AUTHEN START` [user, data] | `AUTHEN REPLY` [status, msg] | 49/TCP | 1.3 |

### Firewall Requirements (Bidirectional)

All connections require **stateful firewall rules** that allow return traffic:

| Source | Destination | Port | Direction | Purpose |
|--------|-------------|------|-----------|---------|
| Network Devices | FreeRADIUS | 2083/TCP | Bidirectional | RadSec auth + response |
| Network Devices | TACACS+ | 49/TCP | Bidirectional | TACACS+ auth + response |
| Go App | FreeRADIUS | 2083/TCP | Bidirectional | RadSec auth + response |
| FreeRADIUS | AAA Proxy | 8443/TCP | Bidirectional | REST API + response |
| AAA Proxy | Okta | 443/TCP | Bidirectional | Okta API + response |
| Users | Go App | 8082/TCP | Bidirectional | Web UI + response |

### Mermaid Sequence Diagram (Bidirectional)

```mermaid
sequenceDiagram
    participant User
    participant GoApp as Go App (8082)
    participant FR as FreeRADIUS (2083)
    participant AAA as AAA Proxy (8443)
    participant Okta as Okta (443)

    User->>GoApp: POST /login {username, password}
    Note over User,GoApp: HTTPS TLS 1.2+

    GoApp->>FR: Access-Request [User-Name, User-Password]
    Note over GoApp,FR: RadSec TLS 1.2+ mTLS (RFC 6614)

    FR->>AAA: POST /radius/auth {username, password, nas_ip}
    Note over FR,AAA: HTTPS TLS 1.2+

    AAA->>Okta: POST /api/v1/authn {username, password}
    Note over AAA,Okta: HTTPS TLS 1.2+

    Okta-->>AAA: 200 OK {status: SUCCESS, _embedded: {user, groups}}
    Note over Okta,AAA: Response with user groups

    AAA-->>FR: 200 OK {result: accept, reply_attributes: {...}}
    Note over AAA,FR: Response with RADIUS attributes

    FR-->>GoApp: Access-Accept [Service-Type, Cisco-AVPair, Reply-Message]
    Note over FR,GoApp: Response with authorization attributes

    GoApp-->>User: 200 OK + Set-Cookie + User Info
    Note over GoApp,User: Session established
```

---

## RFC Compliance

This POC implements the following RFC-compliant security standards:

### [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) - RADIUS over TLS (RadSec)
- **Port:** 2083/TCP ([IANA assigned](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=2083))
- **TLS Version:** 1.2+ REQUIRED (we use 1.2-1.3)
- **Authentication:** Mutual TLS (mTLS) with client certificates
- **Shared Secret:** Fixed to "radsec" when using TLS
- **Reference:** [FreeRADIUS RadSec Configuration](https://wiki.freeradius.org/config/RadSec)

### [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) + [draft-ietf-opsawg-tacacs-tls13](https://datatracker.ietf.org/doc/draft-ietf-opsawg-tacacs-tls13/) - TACACS+ over TLS
- **Port:** 49/TCP (with TLS)
- **TLS Version:** 1.3 REQUIRED per the draft
- **Obsoletes:** MD5 obfuscation mechanism

### [Okta TLS Requirements](https://developer.okta.com/docs/reference/tls/)
- **Port:** 443/TCP (HTTPS)
- **TLS Version:** 1.2 minimum (TLS 1.0/1.1 deprecated)
- **Authentication API:** [developer.okta.com/docs/reference/api/authn](https://developer.okta.com/docs/reference/api/authn/)
- **Rate Limits:** [developer.okta.com/docs/reference/rate-limits](https://developer.okta.com/docs/reference/rate-limits/)

### [BCP 195](https://www.rfc-editor.org/info/bcp195) - TLS Best Practices
- Strong cipher suites only (ECDHE + AES-GCM/ChaCha20)
- Perfect Forward Secrecy (PFS) enabled
- Certificate chain validation
- **Reference:** [RFC 9325 - TLS 1.2 Recommendations](https://datatracker.ietf.org/doc/html/rfc9325)

---

## Quick Start

### Prerequisites
- Docker Desktop 24.0+
- Docker Compose v2.0+
- 4GB RAM minimum
- OpenSSL 1.1.1+ (for certificate generation)
- Ports: 443, 8443, 2083, 1812, 49 available

### Step 1: Generate TLS Certificates
```bash
cd poc
./scripts/generate-certs.sh
```
This generates RFC-compliant certificates for all services.

### Step 2: Start the POC
```bash
./scripts/start.sh
```

### Step 3: Test Authentication
```bash
# Run automated tests
./scripts/test-auth.sh

# Or test manually via web interface (HTTPS)
open https://localhost:8082
```

**Note:** You may need to accept the self-signed certificate warning in your browser.

### Test Credentials
| Username | Password | Role |
|----------|----------|------|
| admin@example.com | SecureAdmin123! | NetAdmin (priv 15) |
| operator@example.com | SecureOps456! | ReadOnly (priv 1) |
| developer@example.com | SecureDev789! | Developer (priv 5) |

### Stop the POC
```bash
./scripts/stop.sh
```

---

## Component Details

### 1. Mock Okta Server (`mock-okta/`)

**Purpose:** Simulates Okta's Authentication API for offline testing.

**Endpoints:**
- `POST /api/v1/authn` - Primary authentication
- `GET /api/v1/users/{id}/groups` - User groups lookup
- `GET /health` - Health check
- `POST /admin/users` - Add test users
- `POST /admin/reset` - Reset database

**Test Users (Pre-configured):**
```json
{
  "admin@example.com": {"groups": ["NetAdmins", "SecurityTeam"]},
  "operator@example.com": {"groups": ["ReadOnlyOps", "NOC"]},
  "developer@example.com": {"groups": ["Developers"]},
  "mfa_user@example.com": {"groups": ["SecurityTeam"], "mfaEnabled": true},
  "suspended@example.com": {"status": "SUSPENDED"}
}
```

**Adding Custom Users:**
```bash
# Using HTTPS (recommended) - use -k for self-signed certs
curl -k -X POST https://localhost:443/admin/users \
  -H "Content-Type: application/json" \
  -d '{
    "login": "newuser@example.com",
    "password": "SecurePass123!",
    "firstName": "New",
    "lastName": "User",
    "groups": ["NOC"]
  }'

# Using HTTP fallback (port 8081)
curl -X POST http://localhost:8081/admin/users \
  -H "Content-Type: application/json" \
  -d '{
    "login": "newuser@example.com",
    "password": "SecurePass123!",
    "firstName": "New",
    "lastName": "User",
    "groups": ["NOC"]
  }'
```

### 2. Okta AAA Proxy (`okta-aaa-proxy/`)

**Purpose:** REST API gateway that FreeRADIUS calls to validate credentials.

**Configuration (Environment Variables):**
| Variable | Default | Description |
|----------|---------|-------------|
| LISTEN_ADDR | :8443 | HTTPS listen address |
| HTTP_FALLBACK_ADDR | :8080 | HTTP fallback for health checks |
| OKTA_ORG_URL | https://mock-okta:443 | Okta base URL (HTTPS) |
| OKTA_MGMT_TOKEN | (empty) | Management API token |
| TLS_ENABLED | true | Enable HTTPS |
| TLS_CERT_FILE | /certs/server/aaa-proxy.crt | Server certificate |
| TLS_KEY_FILE | /certs/server/aaa-proxy.key | Server private key |
| TLS_CA_FILE | /certs/ca/ca.crt | CA certificate |
| RATE_LIMIT_RPS | 100 | Requests per second |

**Role Mappings (edit `role_mapper.go`):**
```go
var defaultRoleMappings = []RoleMapping{
    {"NetAdmins", "netadmin", 15, {"Cisco-AVPair": "shell:priv-lvl=15"}},
    {"NOC", "noc", 7, {"Cisco-AVPair": "shell:priv-lvl=7"}},
    {"ReadOnlyOps", "readonly", 1, {"Cisco-AVPair": "shell:priv-lvl=1"}},
}
```

### 3. FreeRADIUS (`freeradius/`)

**Purpose:** Central RADIUS server that receives auth requests and forwards to AAA Proxy.

**Key Configuration Files:**

| File | Purpose |
|------|---------|
| `clients.conf` | Define allowed RADIUS clients and shared secrets |
| `mods-available/rest` | REST module config for AAA Proxy |
| `sites-available/default` | Main server processing pipeline |
| `users` | User overrides and default auth type |

**Adding a New RADIUS Client:**
Edit `freeradius/config/clients.conf`:
```conf
client my-network-device {
    ipaddr = 10.1.2.3
    secret = MyStrongSecret123!
    require_message_authenticator = yes
    nas_type = cisco
    shortname = my-device
}
```

**Testing with radtest:**
```bash
# From host (requires radtest installed)
radtest admin@example.com SecureAdmin123! localhost 0 testing123

# From inside FreeRADIUS container
docker exec -it freeradius radtest admin@example.com SecureAdmin123! localhost 0 testing123
```

### 4. Go Application (`go-app/`)

**Purpose:** Demo web application showing RADIUS authentication integration.

**Features:**
- Web UI for login
- Session management with cookies
- Role-based access display
- RADIUS authentication client

---

## Configuration Guide

### Shared Secrets Matrix

| Client | FreeRADIUS clients.conf | App Config |
|--------|------------------------|------------|
| localhost | testing123 | radtest default |
| go-app | GoAppRadiusSecret2024! | RADIUS_SECRET env var |
| docker-network | DockerNetworkSecret2024! | All Docker containers |
| RadSec (RFC 6614) | radsec | Fixed per RFC 6614 |

### Environment Variables Reference

**Mock Okta (HTTPS on port 443):**
```bash
LISTEN_ADDR=:443              # HTTPS port
HTTP_FALLBACK_ADDR=:8081      # HTTP health check fallback
TLS_ENABLED=true              # Enable HTTPS
TLS_CERT_FILE=/certs/server/mock-okta.crt
TLS_KEY_FILE=/certs/server/mock-okta.key
```

**AAA Proxy (HTTPS on port 8443):**
```bash
LISTEN_ADDR=:8443                    # HTTPS port
HTTP_FALLBACK_ADDR=:8080             # HTTP health check fallback
OKTA_ORG_URL=https://mock-okta:443   # Okta URL (HTTPS)
OKTA_MGMT_TOKEN=                     # Optional: for group lookups
TLS_ENABLED=true                     # Enable HTTPS
TLS_CERT_FILE=/certs/server/aaa-proxy.crt
TLS_KEY_FILE=/certs/server/aaa-proxy.key
TLS_CA_FILE=/certs/ca/ca.crt
RATE_LIMIT_ENABLED=true
RATE_LIMIT_RPS=100
```

**Go App (HTTPS on port 443, mapped to 8082):**
```bash
LISTEN_ADDR=:443                      # HTTPS port (mapped to 8082 externally)
TLS_ENABLED=true                      # Enable HTTPS
TLS_CERT_FILE=/certs/server/go-app.crt
TLS_KEY_FILE=/certs/server/go-app.key
# RadSec (RFC 6614) - secure RADIUS over TLS
RADIUS_USE_TLS=true                   # Use RadSec
RADIUS_SERVER=freeradius:2083         # RadSec port
RADIUS_TLS_CERT=/certs/radius/radsec-client.crt
RADIUS_TLS_KEY=/certs/radius/radsec-client.key
RADIUS_TLS_CA=/certs/ca/ca.crt
# Legacy RADIUS fallback (for testing)
RADIUS_LEGACY_SERVER=freeradius:1812
RADIUS_SECRET=GoAppRadiusSecret2024!
SESSION_SECRET=change-this-in-production-32chars!
```

---

## Security Considerations

### POC Security (Current State)
⚠️ **WARNING:** This POC has the following known limitations:

1. **Plaintext passwords** in mock-okta (use bcrypt in production)
2. ✅ **TLS enabled** between all services (TLS 1.2+)
3. **Weak session secret** (generate cryptographically random key)
4. **Self-signed certificates** (use CA-signed certs in production)
5. **Permissive RADIUS clients** (restrict to specific IPs)

### Production Security Checklist

- [x] Enable TLS between all services (TLS 1.2+ implemented)
- [ ] Use CA-signed certificates (currently self-signed)
- [ ] Store secrets in vault (HashiCorp Vault, AWS Secrets Manager)
- [ ] Implement proper rate limiting
- [ ] Add audit logging
- [ ] Use strong, unique RADIUS shared secrets (32+ chars)
- [ ] Implement IP whitelisting for RADIUS clients
- [ ] Enable MFA for privileged accounts
- [ ] Set up monitoring and alerting
- [ ] Regular security audits

### Generating Strong Secrets
```bash
# Generate RADIUS shared secret (32 characters)
openssl rand -base64 32

# Generate session secret
openssl rand -hex 32
```

---

## Troubleshooting

### Common Issues

**1. "Connection refused" to FreeRADIUS**
```bash
# Check if FreeRADIUS is running
docker-compose ps freeradius

# View FreeRADIUS logs
docker-compose logs freeradius
```

**2. "Authentication failed" but credentials are correct**
```bash
# Check AAA Proxy can reach Mock Okta (via HTTP fallback)
docker exec okta-aaa-proxy wget -q -O- http://mock-okta:8081/health

# Test AAA Proxy directly (HTTPS with self-signed cert)
curl -k -X POST https://localhost:8443/radius/auth \
  -H "Content-Type: application/json" \
  -d '{"username":"admin@example.com","password":"SecureAdmin123!"}'

# Or use HTTP fallback for testing
curl -X POST http://localhost:8080/radius/auth \
  -H "Content-Type: application/json" \
  -d '{"username":"admin@example.com","password":"SecureAdmin123!"}'
```

**3. "Shared secret mismatch"**
- Verify `clients.conf` secret matches application config
- Secrets are case-sensitive
- Check for trailing whitespace

**4. FreeRADIUS not forwarding to AAA Proxy**
```bash
# Check REST module is enabled
docker exec freeradius ls -la /etc/freeradius/3.0/mods-enabled/rest

# View detailed FreeRADIUS debug
docker-compose logs -f freeradius
```

### Debug Mode

Enable verbose logging:
```bash
# Stop and restart with debug
docker-compose down
docker-compose up  # Run in foreground to see all logs
```

### Log Locations
| Service | Log Command |
|---------|-------------|
| Mock Okta | `docker-compose logs mock-okta` |
| AAA Proxy | `docker-compose logs okta-aaa-proxy` |
| FreeRADIUS | `docker-compose logs freeradius` |
| Go App | `docker-compose logs go-app` |

---

## Production Migration

### Replacing Mock Okta with Real Okta

1. **Update AAA Proxy configuration:**
```bash
OKTA_ORG_URL=https://your-company.okta.com
OKTA_MGMT_TOKEN=your-actual-api-token
```

2. **Configure Okta application:**
   - Enable API Access Management
   - Create API token with appropriate scopes
   - Configure authentication policies

3. **Update TLS settings:**
```bash
TLS_ENABLED=true
TLS_CERT_FILE=/certs/server.crt
TLS_KEY_FILE=/certs/server.key
```

### Network Device Integration

**Cisco IOS Configuration:**
```
aaa new-model
aaa authentication login default group radius local
aaa authorization exec default group radius local
radius server FREERADIUS
  address ipv4 <freeradius-ip> auth-port 1812 acct-port 1813
  key <shared-secret>
```

**Juniper JunOS Configuration:**
```
set system authentication-order [radius password]
set system radius-server <freeradius-ip> secret <shared-secret>
set system radius-server <freeradius-ip> port 1812
```

---

## File Structure

```
poc/
├── docker-compose.yml          # Orchestration
├── docs/
│   └── ENGINEER_GUIDE.md       # This document
├── mock-okta/                  # Mock Okta server
│   ├── Dockerfile
│   ├── go.mod
│   ├── main.go
│   ├── handlers.go
│   └── admin.go
├── okta-aaa-proxy/             # FreeRADIUS ↔ Okta bridge
│   ├── Dockerfile
│   ├── go.mod
│   ├── main.go
│   ├── okta_client.go
│   ├── auth_handler.go
│   ├── role_mapper.go
│   └── middleware.go
├── freeradius/                 # RADIUS server
│   ├── Dockerfile
│   ├── config/
│   │   ├── radiusd.conf
│   │   ├── clients.conf
│   │   ├── users
│   │   ├── mods-available/rest
│   │   └── sites-available/default
│   └── scripts/
│       └── healthcheck.sh
├── go-app/                     # Demo web application
│   ├── Dockerfile
│   ├── go.mod
│   ├── main.go
│   ├── handlers.go
│   ├── radius.go
│   ├── templates/
│   │   ├── home.html
│   │   ├── login.html
│   │   └── dashboard.html
│   └── static/css/style.css
├── tacacs/                     # TACACS+ integration
│   ├── Dockerfile
│   ├── tac_plus.conf
│   ├── pam_radius_auth.conf
│   └── pam.d/tacplus
└── scripts/                    # Management scripts
    ├── start.sh
    ├── stop.sh
    ├── test-auth.sh
    └── generate-certs.sh
```

---

## Reference Links

### Official Documentation

| Product | Documentation | Getting Started |
|---------|---------------|-----------------|
| **Okta** | [developer.okta.com/docs](https://developer.okta.com/docs/) | [Okta Getting Started](https://developer.okta.com/docs/guides/) |
| **FreeRADIUS** | [freeradius.org/documentation](https://freeradius.org/documentation/) | [FreeRADIUS Wiki](https://wiki.freeradius.org/) |
| **Go** | [go.dev/doc](https://go.dev/doc/) | [Go Tutorial](https://go.dev/doc/tutorial/getting-started) |
| **Docker** | [docs.docker.com](https://docs.docker.com/) | [Docker Get Started](https://docs.docker.com/get-started/) |

### Okta API References

| API | Documentation |
|-----|---------------|
| Authentication API | [developer.okta.com/docs/reference/api/authn](https://developer.okta.com/docs/reference/api/authn/) |
| Users API | [developer.okta.com/docs/reference/api/users](https://developer.okta.com/docs/reference/api/users/) |
| Groups API | [developer.okta.com/docs/reference/api/groups](https://developer.okta.com/docs/reference/api/groups/) |
| Rate Limits | [developer.okta.com/docs/reference/rate-limits](https://developer.okta.com/docs/reference/rate-limits/) |
| TLS Requirements | [developer.okta.com/docs/reference/tls](https://developer.okta.com/docs/reference/tls/) |
| Error Codes | [developer.okta.com/docs/reference/error-codes](https://developer.okta.com/docs/reference/error-codes/) |

### FreeRADIUS References

| Topic | Documentation |
|-------|---------------|
| Configuration Guide | [wiki.freeradius.org/config](https://wiki.freeradius.org/config/Configuration-files) |
| rlm_rest Module | [wiki.freeradius.org/modules/Rlm_rest](https://wiki.freeradius.org/modules/Rlm_rest) |
| RadSec (TLS) | [wiki.freeradius.org/config/RadSec](https://wiki.freeradius.org/config/RadSec) |
| Clients Configuration | [wiki.freeradius.org/config/Clients](https://wiki.freeradius.org/config/Clients) |
| RADIUS Attributes | [freeradius.org/rfc/attributes.html](https://freeradius.org/rfc/attributes.html) |
| Debugging | [wiki.freeradius.org/guide/Debugging](https://wiki.freeradius.org/guide/Debugging) |

### RFC Standards

| RFC | Title | Link |
|-----|-------|------|
| RFC 2865 | RADIUS Protocol | [datatracker.ietf.org/doc/html/rfc2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| RFC 2866 | RADIUS Accounting | [datatracker.ietf.org/doc/html/rfc2866](https://datatracker.ietf.org/doc/html/rfc2866) |
| RFC 5176 | Dynamic Authorization (CoA/Disconnect) | [datatracker.ietf.org/doc/html/rfc5176](https://datatracker.ietf.org/doc/html/rfc5176) |
| RFC 6614 | RADIUS over TLS (RadSec) | [datatracker.ietf.org/doc/html/rfc6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| RFC 6613 | RADIUS over TCP | [datatracker.ietf.org/doc/html/rfc6613](https://datatracker.ietf.org/doc/html/rfc6613) |
| RFC 8907 | TACACS+ Protocol | [datatracker.ietf.org/doc/html/rfc8907](https://datatracker.ietf.org/doc/html/rfc8907) |
| RFC 8446 | TLS 1.3 | [datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446) |
| RFC 9325 | TLS 1.2 Recommendations | [datatracker.ietf.org/doc/html/rfc9325](https://datatracker.ietf.org/doc/html/rfc9325) |
| BCP 195 | TLS Best Practices | [rfc-editor.org/info/bcp195](https://www.rfc-editor.org/info/bcp195) |

### Vendor-Specific RADIUS Attributes

| Vendor | VSA Documentation |
|--------|-------------------|
| Cisco | [cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book/sec-rad-ov-ietf-attr.html](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book/sec-rad-ov-ietf-attr.html) |
| Juniper | [juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/radius-authentication.html](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/radius-authentication.html) |
| Arista | [arista.com/en/um-eos/eos-radius](https://www.arista.com/en/um-eos/eos-radius) |

### Go Libraries Used

| Library | Documentation | Purpose |
|---------|---------------|---------|
| net/http | [pkg.go.dev/net/http](https://pkg.go.dev/net/http) | HTTP server/client |
| crypto/tls | [pkg.go.dev/crypto/tls](https://pkg.go.dev/crypto/tls) | TLS configuration |
| html/template | [pkg.go.dev/html/template](https://pkg.go.dev/html/template) | HTML templating |
| layeh/radius | [pkg.go.dev/layeh.com/radius](https://pkg.go.dev/layeh.com/radius) | RADIUS client |

### Security References

| Resource | Link |
|----------|------|
| NIST SP 800-57 (Key Management) | [csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final) |
| NIST SP 800-63B (Authentication) | [pages.nist.gov/800-63-3/sp800-63b.html](https://pages.nist.gov/800-63-3/sp800-63b.html) |
| OWASP Authentication Cheatsheet | [cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) |
| CIS Benchmarks | [cisecurity.org/cis-benchmarks](https://www.cisecurity.org/cis-benchmarks) |

---

## Support

For issues or questions:
1. Check the troubleshooting section above
2. Review service logs: `docker-compose logs -f`
3. Verify all services are healthy: `docker-compose ps`
4. Test each component individually using the test script

### Community Resources

| Resource | Link |
|----------|------|
| FreeRADIUS Mailing List | [lists.freeradius.org](https://lists.freeradius.org/mailman/listinfo/) |
| Okta Developer Forum | [devforum.okta.com](https://devforum.okta.com/) |
| Go Forum | [forum.golangbridge.org](https://forum.golangbridge.org/) |
| Stack Overflow (RADIUS) | [stackoverflow.com/questions/tagged/radius](https://stackoverflow.com/questions/tagged/radius) |

