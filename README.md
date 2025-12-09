# Okta-FreeRADIUS Centralized Authentication POC

[![RFC 6614](https://img.shields.io/badge/RFC-6614-blue)](https://datatracker.ietf.org/doc/html/rfc6614)
[![RFC 8907](https://img.shields.io/badge/RFC-8907-blue)](https://datatracker.ietf.org/doc/html/rfc8907)
[![TLS 1.2+](https://img.shields.io/badge/TLS-1.2%2B-green)](https://datatracker.ietf.org/doc/html/rfc8446)

A production-grade Proof of Concept demonstrating centralized AAA (Authentication, Authorization, Accounting) using **FreeRADIUS** integrated with **Okta** identity provider. This POC implements RFC-compliant secure protocols including RadSec (RADIUS over TLS) and TACACS+ with TLS 1.3.

## 🏗️ Architecture Overview

### High-Level Component Diagram

```
┌──────────────────┐                           ┌──────────────────┐
│  Network Devices │                           │   Web            │
│  (Cisco/Juniper/ │                           │   Application    │
│   Arista)        │                           │   (Go App)       │
└────────┬─────────┘                           └────────┬─────────┘
         │                                              │
         │  ┌────────────────────────────────────┐      │
         │  │  BIDIRECTIONAL COMMUNICATION       │      │
         │  │  ← Request / Response →            │      │
         │  └────────────────────────────────────┘      │
         │                                              │
         │ RadSec (TCP/2083) ─────────────────────┐     │ RadSec (TCP/2083)
         │ ← Access-Request                       │     │ ← Access-Request
         │ → Access-Accept/Reject                 │     │ → Access-Accept/Reject
         │                                        │     │
         │ TACACS+ (TCP/49) ──────────────────┐   │     │
         │ ← Auth Request                     │   │     │
         │ → Auth Reply                       │   │     │
         │                                    │   │     │
         └────────────────────────────────────┼───┼─────┘
                                              │   │
                                     ┌────────▼───▼────────┐
                                     │                     │
                                     │    FreeRADIUS       │
                                     │    (RFC 6614)       │
                                     │                     │
                                     │ Ports:              │
                                     │ • 2083/TCP RadSec   │
                                     │ • 1812/UDP Legacy   │
                                     └──────────┬──────────┘
                                                │
                                     HTTPS (TCP/8443)
                                     ← POST /radius/auth (credentials)
                                     → JSON {result, attributes}
                                                │
                                     ┌──────────▼──────────┐
                                     │                     │
                                     │   Okta AAA Proxy    │
                                     │                     │
                                     │ Features:           │
                                     │ • Role Mapping      │
                                     │ • Brute Force Prot. │
                                     │ • Audit Logging     │
                                     └──────────┬──────────┘
                                                │
                                     HTTPS (TCP/443)
                                     ← POST /api/v1/authn (credentials)
                                     → JSON {status, user, _embedded}
                                                │
                                     ┌──────────▼──────────┐
                                     │                     │
                                     │       Okta          │
                                     │    (or Mock)        │
                                     │                     │
                                     │ APIs:               │
                                     │ • /api/v1/authn     │
                                     │ • /api/v1/users     │
                                     └─────────────────────┘
```

### Detailed Bidirectional Authentication Flow

```
┌─────────┐       ┌──────────┐       ┌──────────┐       ┌──────────┐       ┌─────────┐
│  User   │       │  Go App  │       │FreeRADIUS│       │AAA Proxy │       │  Okta   │
└────┬────┘       └────┬─────┘       └────┬─────┘       └────┬─────┘       └────┬────┘
     │                 │                  │                  │                  │
     │ 1. HTTPS POST   │                  │                  │                  │
     │ ───────────────>│                  │                  │                  │
     │ {user, pass}    │                  │                  │                  │
     │                 │                  │                  │                  │
     │                 │ 2. RadSec (TLS)  │                  │                  │
     │                 │ ────────────────>│                  │                  │
     │                 │ Access-Request   │                  │                  │
     │                 │ [RFC 2865]       │                  │                  │
     │                 │                  │                  │                  │
     │                 │                  │ 3. HTTPS POST    │                  │
     │                 │                  │ ────────────────>│                  │
     │                 │                  │ /radius/auth     │                  │
     │                 │                  │                  │                  │
     │                 │                  │                  │ 4. HTTPS POST    │
     │                 │                  │                  │ ────────────────>│
     │                 │                  │                  │ /api/v1/authn    │
     │                 │                  │                  │                  │
     │                 │                  │                  │ 5. JSON Response │
     │                 │                  │                  │ <────────────────│
     │                 │                  │                  │ {status, user,   │
     │                 │                  │                  │  _embedded}      │
     │                 │                  │                  │                  │
     │                 │                  │ 6. JSON Response │                  │
     │                 │                  │ <────────────────│                  │
     │                 │                  │ {result, attrs}  │                  │
     │                 │                  │                  │                  │
     │                 │ 7. RadSec (TLS)  │                  │                  │
     │                 │ <────────────────│                  │                  │
     │                 │ Access-Accept/   │                  │                  │
     │                 │ Access-Reject    │                  │                  │
     │                 │ [RFC 2865]       │                  │                  │
     │                 │                  │                  │                  │
     │ 8. HTTPS Resp   │                  │                  │                  │
     │ <───────────────│                  │                  │                  │
     │ Session Cookie  │                  │                  │                  │
     │ + User Data     │                  │                  │                  │
     │                 │                  │                  │                  │
     ▼                 ▼                  ▼                  ▼                  ▼
```

### Bidirectional Protocol Details

| Layer | Request (→) | Response (←) | Protocol | Port |
|-------|-------------|--------------|----------|------|
| User → Go App | HTTPS POST `/login` (credentials) | Set-Cookie, HTML/JSON | HTTP/1.1 over TLS 1.2+ | 8082/TCP |
| Go App → FreeRADIUS | Access-Request (User-Name, User-Password, NAS-IP-Address) | Access-Accept/Reject + Attributes | RADIUS over TLS (RadSec) | 2083/TCP |
| FreeRADIUS → AAA Proxy | POST `/radius/auth` (JSON: username, password, nas_ip) | JSON: result, reply_attributes | HTTP/1.1 over TLS 1.2+ | 8443/TCP |
| AAA Proxy → Okta | POST `/api/v1/authn` (JSON: username, password) | JSON: status, sessionToken, _embedded | HTTP/1.1 over TLS 1.2+ | 443/TCP |
| Network Device → FreeRADIUS | Access-Request (credentials) | Access-Accept/Reject + VSAs | RadSec (RFC 6614) | 2083/TCP |
| Network Device → TACACS+ | AUTHEN START (user, pass) | AUTHEN REPLY (status, data) | TACACS+ over TLS 1.3 | 49/TCP |

## 📋 Table of Contents

- [Features](#-features)
- [Quick Start](#-quick-start)
- [RFC Compliance](#-rfc-compliance)
- [Security Architecture](#-security-architecture)
- [Components](#-components)
- [API Documentation](#-api-documentation)
- [Testing](#-testing)
- [Production Deployment](#-production-deployment)
- [Documentation](#-documentation)
- [Reference Links](#-reference-links)

## ✨ Features

| Feature | Description | Standard |
|---------|-------------|----------|
| **RadSec** | RADIUS over TLS with mTLS | [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| **TACACS+ TLS** | Device administration with TLS 1.3 | [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) |
| **Okta Integration** | Centralized identity via REST API | [Okta Auth API](https://developer.okta.com/docs/reference/api/authn/) |
| **Role Mapping** | Okta groups → RADIUS attributes | [RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| **Brute Force Protection** | Account lockout after failed attempts | [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) |
| **Audit Logging** | Structured authentication logging | [SOC 2 Compliance](https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/sorhome) |
| **TLS 1.2+** | Strong encryption everywhere | [BCP 195](https://www.rfc-editor.org/info/bcp195) |

## 🚀 Quick Start

### Prerequisites

| Requirement | Version | Installation |
|-------------|---------|--------------|
| Docker | 20.10+ | [Install Docker](https://docs.docker.com/get-docker/) |
| Docker Compose | 2.0+ | [Install Compose](https://docs.docker.com/compose/install/) |
| Git | 2.0+ | [Install Git](https://git-scm.com/downloads) |
| Make | Any | Pre-installed on macOS/Linux |

### One-Command Setup

```bash
# Clone and start
git clone <repository-url>
cd poc
make setup
```

This command will:
1. Generate RFC-compliant TLS certificates (RSA 4096-bit)
2. Build all Docker containers
3. Start all services with health checks
4. Display access URLs

### Access Points

| Service | URL | Credentials |
|---------|-----|-------------|
| Web Application | https://localhost:8082 | See below |
| Mock Okta | https://localhost:443 | API only |
| AAA Proxy | https://localhost:8443 | API only |
| FreeRADIUS RadSec | localhost:2083/tcp | Certificate auth |
| FreeRADIUS Legacy | localhost:1812/udp | Shared secret |
| TACACS+ | localhost:49/tcp | Certificate auth |

### Test Credentials

| Username | Password | Role | Privilege Level |
|----------|----------|------|-----------------|
| admin@example.com | SecureAdmin123! | NetAdmins | 15 (Full Admin) |
| operator@example.com | SecureOps456! | ReadOnlyOps | 1 (Read Only) |
| developer@example.com | SecureDev789! | Developers | 5 (Limited) |

### Makefile Commands

```bash
make setup          # Complete first-time setup
make start          # Start all services
make stop           # Stop all services
make test           # Run all tests
make logs           # Follow service logs
make health         # Check service health
make clean-all      # Complete cleanup
make help           # Show all commands
```

## 📜 RFC Compliance

This POC implements the following RFC standards:

### Network Protocols

| RFC | Title | Implementation | Port |
|-----|-------|----------------|------|
| [RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865) | RADIUS Protocol | FreeRADIUS | 1812/UDP |
| [RFC 2866](https://datatracker.ietf.org/doc/html/rfc2866) | RADIUS Accounting | FreeRADIUS | 1813/UDP |
| [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) | RADIUS over TLS (RadSec) | FreeRADIUS + Go App | 2083/TCP |
| [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) | TACACS+ Protocol | tac_plus | 49/TCP |

### Security Standards

| Standard | Title | Implementation |
|----------|-------|----------------|
| [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) | TLS 1.3 | TACACS+ |
| [BCP 195](https://www.rfc-editor.org/info/bcp195) | TLS Best Practices | All services |
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | X.509 Certificates | Certificate generation |
| [NIST SP 800-57](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final) | Key Management | RSA 4096-bit keys |

## 🔐 Security Architecture

### TLS Configuration

All services use TLS 1.2+ with strong cipher suites per [BCP 195](https://www.rfc-editor.org/info/bcp195):

| Component | TLS Version | Cipher Suites | Authentication |
|-----------|-------------|---------------|----------------|
| Mock Okta | 1.2 - 1.3 | ECDHE + AES-GCM | Server certificate |
| AAA Proxy | 1.2 - 1.3 | ECDHE + AES-GCM | Server certificate |
| Go App | 1.2 - 1.3 | ECDHE + AES-GCM | Server certificate |
| RadSec | 1.2 - 1.3 | ECDHE + AES-GCM | mTLS (client + server) |
| TACACS+ | 1.3 only | TLS 1.3 ciphers | Server certificate |

### Certificate Architecture

```
certs/
├── ca/
│   ├── ca.crt              # Root CA certificate
│   └── ca.key              # Root CA private key (4096-bit RSA)
├── server/
│   ├── mock-okta.crt       # Mock Okta server cert
│   ├── aaa-proxy.crt       # AAA Proxy server cert
│   └── go-app.crt          # Go App server cert
├── radius/
│   ├── radsec-server.crt   # FreeRADIUS RadSec server cert
│   └── radsec-client.crt   # Go App RadSec client cert (mTLS)
├── tacacs/
│   └── tacacs-server.crt   # TACACS+ server cert
└── dh/
    └── dh4096.pem          # DH parameters for PFS
```

### Authentication Flow

```
1. User submits credentials to Go App (HTTPS)
2. Go App sends RADIUS Access-Request via RadSec (TLS)
3. FreeRADIUS receives request, calls AAA Proxy via REST (HTTPS)
4. AAA Proxy authenticates with Okta API (HTTPS)
5. Okta returns authentication result + user groups
6. AAA Proxy maps groups to RADIUS attributes
7. FreeRADIUS returns Access-Accept/Reject
8. Go App creates user session
```

## 📦 Components

### 1. Mock Okta (`mock-okta/`)

Simulates Okta Authentication and Management APIs for local testing.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/authn` | POST | [Authentication API](https://developer.okta.com/docs/reference/api/authn/) |
| `/api/v1/users/{id}/groups` | GET | [User Groups API](https://developer.okta.com/docs/reference/api/users/#get-user-s-groups) |
| `/health` | GET | Health check |

**Tech Stack:** Go 1.21+, net/http, TLS 1.2+

### 2. Okta AAA Proxy (`okta-aaa-proxy/`)

Bridges FreeRADIUS to Okta via [rlm_rest module](https://wiki.freeradius.org/modules/Rlm_rest).

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/radius/auth` | POST | RADIUS authentication (from FreeRADIUS) |
| `/health` | GET | Health check |
| `/metrics` | GET | Prometheus metrics |

**Features:**
- Brute force protection (5 failures → 15 min lockout)
- Rate limiting (100 req/sec)
- Audit logging (JSON structured)
- Role mapping (Okta groups → RADIUS attributes)

### 3. FreeRADIUS (`freeradius/`)

Industry-standard RADIUS server with [rlm_rest](https://wiki.freeradius.org/modules/Rlm_rest) module.

**Configuration Files:**
- `radiusd.conf` - Main server configuration
- `clients.conf` - RADIUS client definitions
- `mods-available/rest` - REST module configuration
- `sites-available/default` - Default virtual server
- `sites-available/radsec` - RadSec virtual server

**Ports:**
| Port | Protocol | Purpose |
|------|----------|---------|
| 2083/TCP | RadSec | RADIUS over TLS ([RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614)) |
| 1812/UDP | RADIUS | Legacy authentication ([RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865)) |
| 1813/UDP | RADIUS | Accounting ([RFC 2866](https://datatracker.ietf.org/doc/html/rfc2866)) |

### 4. Go Application (`go-app/`)

Sample web application demonstrating RADIUS authentication.

**Features:**
- RadSec client with mTLS
- Secure session management
- Login/logout functionality
- Role-based access display

### 5. TACACS+ (`tacacs/`)

Device administration protocol with TLS 1.3 per [draft-ietf-opsawg-tacacs-tls13](https://datatracker.ietf.org/doc/draft-ietf-opsawg-tacacs-tls13/).

## 📚 API Documentation

OpenAPI 3.0 specifications are available:

- [AAA Proxy API](docs/api/openapi-okta-aaa-proxy.yaml)
- [Mock Okta API](docs/api/openapi-mock-okta.yaml)

## 🧪 Testing

### Run All Tests

```bash
make test
```

### Unit Tests

```bash
make test-unit
```

### Integration Tests

```bash
make test-integration
```

### Manual Testing

```bash
# Test authentication flow
./scripts/test-auth.sh

# Test with radtest (if installed)
radtest admin@example.com SecureAdmin123! localhost 0 testing123
```

## 🏭 Production Deployment

⚠️ **This POC requires significant changes for production. See:**

- [Production Deployment Guide](docs/PRODUCTION_GUIDE.md)
- [Security Guide](docs/SECURITY.md)

### Critical Production Requirements

| Area | POC State | Production Requirement |
|------|-----------|------------------------|
| Certificates | Self-signed | CA-signed (DigiCert, Let's Encrypt) |
| Secrets | Hardcoded | HashiCorp Vault / AWS Secrets Manager |
| Passwords | Plaintext comparison | bcrypt hashing |
| Okta | Mock server | Real Okta tenant |
| Logging | Console | SIEM integration |
| Monitoring | Basic health | Prometheus + Grafana |

## 📖 Documentation

| Document | Description |
|----------|-------------|
| [ENGINEER_GUIDE.md](docs/ENGINEER_GUIDE.md) | Complete technical guide |
| [SETUP.md](docs/SETUP.md) | Step-by-step setup instructions |
| [QUICK_REFERENCE.md](docs/QUICK_REFERENCE.md) | Command reference card |
| [SECURITY.md](docs/SECURITY.md) | Security considerations |

## 🔗 Reference Links

### Official Documentation

| Product | Documentation |
|---------|---------------|
| Okta Developer | https://developer.okta.com/docs/ |
| Okta Authentication API | https://developer.okta.com/docs/reference/api/authn/ |
| Okta TLS Requirements | https://developer.okta.com/docs/reference/tls/ |
| FreeRADIUS | https://freeradius.org/documentation/ |
| FreeRADIUS Wiki | https://wiki.freeradius.org/ |
| FreeRADIUS rlm_rest | https://wiki.freeradius.org/modules/Rlm_rest |
| FreeRADIUS RadSec | https://wiki.freeradius.org/config/RadSec |
| Go Documentation | https://go.dev/doc/ |
| Docker | https://docs.docker.com/ |

### RFC Standards

| RFC | Title | URL |
|-----|-------|-----|
| RFC 2865 | RADIUS Protocol | https://datatracker.ietf.org/doc/html/rfc2865 |
| RFC 2866 | RADIUS Accounting | https://datatracker.ietf.org/doc/html/rfc2866 |
| RFC 5176 | Dynamic Authorization | https://datatracker.ietf.org/doc/html/rfc5176 |
| RFC 6613 | RADIUS over TCP | https://datatracker.ietf.org/doc/html/rfc6613 |
| RFC 6614 | RADIUS over TLS (RadSec) | https://datatracker.ietf.org/doc/html/rfc6614 |
| RFC 8446 | TLS 1.3 | https://datatracker.ietf.org/doc/html/rfc8446 |
| RFC 8907 | TACACS+ Protocol | https://datatracker.ietf.org/doc/html/rfc8907 |
| RFC 9325 | TLS Recommendations | https://datatracker.ietf.org/doc/html/rfc9325 |
| BCP 195 | TLS Best Practices | https://www.rfc-editor.org/info/bcp195 |

### Security Standards

| Standard | URL |
|----------|-----|
| NIST SP 800-57 | https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final |
| NIST SP 800-63B | https://pages.nist.gov/800-63-3/sp800-63b.html |
| OWASP Authentication | https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html |
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks |

### Vendor RADIUS Attributes

| Vendor | Documentation |
|--------|---------------|
| Cisco IOS RADIUS | https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book/sec-rad-ov-ietf-attr.html |
| Juniper RADIUS | https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/radius-authentication.html |
| Arista RADIUS | https://www.arista.com/en/um-eos/eos-radius |

## 📄 License

Internal Use Only - Security Engineering Team

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Run tests: `make test`
4. Submit a pull request

---

**Questions?** See [ENGINEER_GUIDE.md](docs/ENGINEER_GUIDE.md) or contact the Security Engineering Team.


