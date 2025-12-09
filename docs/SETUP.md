# Complete Setup Guide - From Scratch

This guide walks you through setting up the Okta-FreeRADIUS POC from a fresh machine.

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Installation Steps](#installation-steps)
3. [Verification](#verification)
4. [Testing](#testing)
5. [Troubleshooting](#troubleshooting)
6. [Reference Links](#reference-links)

---

## Prerequisites

### Required Software

| Software | Minimum Version | Purpose | Installation |
|----------|-----------------|---------|--------------|
| Docker Desktop | 24.0+ | Container runtime | [docker.com/get-docker](https://www.docker.com/get-started/) |
| Docker Compose | 2.0+ | Service orchestration | [docs.docker.com/compose](https://docs.docker.com/compose/install/) |
| OpenSSL | 1.1.1+ | Certificate generation | [openssl.org](https://www.openssl.org/source/) |
| Git | 2.0+ | Clone repository | [git-scm.com](https://git-scm.com/downloads) |
| Go | 1.21+ | (Optional) Local development | [go.dev/dl](https://go.dev/dl/) |
| Make | 3.81+ | Build automation | [gnu.org/software/make](https://www.gnu.org/software/make/) |

### System Requirements

- **RAM:** 4GB minimum (8GB recommended)
- **Disk:** 2GB free space
- **OS:** macOS, Linux, or Windows with WSL2

### Required Ports

Ensure these ports are available (not used by other services):

| Port | Protocol | Service | RFC/Standard |
|------|----------|---------|--------------|
| 443 | TCP | Mock Okta (HTTPS) | [Okta TLS Requirements](https://developer.okta.com/docs/reference/tls/) |
| 8443 | TCP | AAA Proxy (HTTPS) | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| 8082 | TCP | Go App (HTTPS) | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| 2083 | TCP | RadSec | [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| 1812 | UDP | RADIUS (legacy) | [RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| 1813 | UDP | RADIUS Accounting | [RFC 2866](https://datatracker.ietf.org/doc/html/rfc2866) |
| 49 | TCP | TACACS+ | [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) |

### Bidirectional Data Flow

All connections are **bidirectional** (request → response). Ensure your firewall allows stateful connections:

```
┌─────────────┐       ┌───────────┐       ┌───────────┐       ┌──────────┐       ┌────────┐
│    User     │       │  Go App   │       │FreeRADIUS │       │AAA Proxy │       │  Okta  │
└──────┬──────┘       └─────┬─────┘       └─────┬─────┘       └────┬─────┘       └───┬────┘
       │                    │                   │                  │                 │
       │ ─── HTTPS POST ───>│                   │                  │                 │
       │ <── HTTPS 200 OK ──│                   │                  │                 │
       │     (8082/TCP)     │                   │                  │                 │
       │                    │ ── Access-Req ───>│                  │                 │
       │                    │ <─ Access-Acc/Rej │                  │                 │
       │                    │    (2083/TCP)     │                  │                 │
       │                    │                   │ ── HTTPS POST ──>│                 │
       │                    │                   │ <─ HTTPS 200 OK ─│                 │
       │                    │                   │    (8443/TCP)    │                 │
       │                    │                   │                  │ ── HTTPS POST ─>│
       │                    │                   │                  │ <─ HTTPS 200 OK │
       │                    │                   │                  │    (443/TCP)    │
       ▼                    ▼                   ▼                  ▼                 ▼
```

---

## Installation Steps

### Step 1: Verify Prerequisites

```bash
# Check Docker
docker --version
# Expected: Docker version 24.x.x or higher

# Check Docker Compose
docker compose version
# Expected: Docker Compose version v2.x.x or higher

# Check OpenSSL
openssl version
# Expected: OpenSSL 1.1.1 or higher

# Check Make
make --version
# Expected: GNU Make 3.81 or higher
```

### Step 2: Clone the Repository

```bash
git clone <repository-url>
cd <repository>/poc
```

### Step 3: Start Docker Desktop

Ensure Docker Desktop is running:
- **macOS:** Click Docker icon in menu bar → "Docker Desktop is running"
- **Windows:** Check system tray for Docker icon
- **Linux:** Run `sudo systemctl start docker`

Verify Docker is running:
```bash
docker info
# Should show Docker system information without errors
```

### Step 4: Run Complete Setup

The easiest way to set up everything:

```bash
make setup
```

This command will:
1. Generate TLS certificates (RFC-compliant)
2. Build all Docker images
3. Start all services
4. Verify service health

**Expected output:**
```
🔐 Generating TLS certificates...
   ✓ Root CA certificate generated
   ✓ RadSec server certificate generated
   ...
📦 Building Docker images...
🚀 Starting services...
✅ Setup complete! Access the web app at: https://localhost:8082
```

### Step 5: Verify Services Are Running

```bash
make status
```

**Expected output:**
```
NAME            STATUS    PORTS
freeradius      running   1812/udp, 1813/udp, 2083/tcp
go-app          running   0.0.0.0:8082->443/tcp
mock-okta       running   0.0.0.0:443->443/tcp, 0.0.0.0:8081->8081/tcp
okta-aaa-proxy  running   0.0.0.0:8443->8443/tcp, 0.0.0.0:8080->8080/tcp
tacacs          running   0.0.0.0:49->49/tcp
```

---

## Verification

### Check Service Health

```bash
make health
```

### Access the Web Application

1. Open your browser to: **https://localhost:8082**
2. Accept the self-signed certificate warning:
   - **Chrome:** Click "Advanced" → "Proceed to localhost"
   - **Firefox:** Click "Advanced" → "Accept the Risk and Continue"
   - **Safari:** Click "Show Details" → "visit this website"

3. Log in with test credentials:
   - **Username:** `admin@example.com`
   - **Password:** `SecureAdmin123!`

### Test Authentication via Command Line

```bash
make test-auth
```

---

## Testing

### Run All Tests

```bash
make test
```

### Run Unit Tests Only

```bash
make test-unit
```

### Run Integration Tests

```bash
make test-integration
```

---

## Troubleshooting

### Common Issues

#### 1. "Port already in use"

```bash
# Find what's using the port (e.g., 443)
lsof -i :443

# Kill the process or change the port in docker-compose.yml
```

#### 2. "Cannot connect to Docker daemon"

```bash
# Ensure Docker Desktop is running
# macOS/Windows: Start Docker Desktop application
# Linux: sudo systemctl start docker
```

#### 3. "Certificate errors"

```bash
# Regenerate certificates
make certs-regen
make restart
```

#### 4. "Service not healthy"

```bash
# Check service logs
make logs

# Or specific service
make logs-radius
make logs-proxy
```

#### 5. "Authentication failed"

```bash
# Test AAA Proxy directly
curl -sk https://localhost:8443/health

# Check if Mock Okta is responding
curl -sk https://localhost:443/health
```

### View Logs

```bash
# All services
make logs

# Specific service
make logs-radius
make logs-okta
make logs-proxy
make logs-app
```

### Shell Access

```bash
# Access FreeRADIUS container
make shell-radius

# Access Mock Okta container
make shell-okta
```

### Complete Reset

If something is broken, do a complete reset:

```bash
make clean-all
make setup
```

---

## Next Steps

1. **Read the Engineer Guide:** `docs/ENGINEER_GUIDE.md`
2. **Review Security Guide:** `docs/SECURITY.md`
3. **Check API Documentation:** `docs/api/`
4. **Run Tests:** `make test`

---

## Quick Reference

| Command | Description |
|---------|-------------|
| `make setup` | Complete first-time setup |
| `make start` | Start all services |
| `make stop` | Stop all services |
| `make restart` | Restart all services |
| `make test` | Run all tests |
| `make logs` | View all logs |
| `make status` | Check service status |
| `make health` | Check service health |
| `make clean-all` | Complete cleanup |
| `make help` | Show all commands |

---

## Reference Links

### Official Documentation

| Product | Documentation |
|---------|---------------|
| **Okta** | [developer.okta.com](https://developer.okta.com/docs/) |
| **FreeRADIUS** | [freeradius.org/documentation](https://freeradius.org/documentation/) |
| **Go** | [go.dev/doc](https://go.dev/doc/) |
| **Docker** | [docs.docker.com](https://docs.docker.com/) |
| **Docker Compose** | [docs.docker.com/compose](https://docs.docker.com/compose/) |

### RFC Standards

| RFC | Title | Link |
|-----|-------|------|
| RFC 2865 | RADIUS Protocol | [datatracker.ietf.org/doc/html/rfc2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| RFC 2866 | RADIUS Accounting | [datatracker.ietf.org/doc/html/rfc2866](https://datatracker.ietf.org/doc/html/rfc2866) |
| RFC 6614 | RADIUS over TLS (RadSec) | [datatracker.ietf.org/doc/html/rfc6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| RFC 8907 | TACACS+ Protocol | [datatracker.ietf.org/doc/html/rfc8907](https://datatracker.ietf.org/doc/html/rfc8907) |
| RFC 8446 | TLS 1.3 | [datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446) |
| BCP 195 | TLS Best Practices | [rfc-editor.org/info/bcp195](https://www.rfc-editor.org/info/bcp195) |

### Security References

| Resource | Link |
|----------|------|
| NIST SP 800-57 (Key Management) | [csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final) |
| Okta TLS Requirements | [developer.okta.com/docs/reference/tls](https://developer.okta.com/docs/reference/tls/) |
| Okta Authentication API | [developer.okta.com/docs/reference/api/authn](https://developer.okta.com/docs/reference/api/authn/) |
| FreeRADIUS rlm_rest | [wiki.freeradius.org/modules/Rlm_rest](https://wiki.freeradius.org/modules/Rlm_rest) |

