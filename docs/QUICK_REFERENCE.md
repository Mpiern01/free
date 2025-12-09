# Quick Reference Card

## Service URLs (RFC-Compliant Secure Ports)
| Service | URL/Port | Protocol | RFC/Standard |
|---------|----------|----------|--------------|
| Web App | https://localhost:8082 | HTTPS (TLS 1.2+) | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| Mock Okta | https://localhost:443 | HTTPS (TLS 1.2+) | [Okta TLS](https://developer.okta.com/docs/reference/tls/) |
| AAA Proxy | https://localhost:8443 | HTTPS (TLS 1.2+) | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| FreeRADIUS RadSec | localhost:2083/tcp | RadSec (TLS 1.2+) | [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| FreeRADIUS Legacy | localhost:1812/udp | RADIUS | [RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| TACACS+ | localhost:49/tcp | TACACS+ (TLS 1.3) | [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) |

## Bidirectional Communication Flow

All protocols are **request ↔ response** (bidirectional):

| Step | Direction | Protocol | Data |
|------|-----------|----------|------|
| 1 | User → Go App | HTTPS POST | Credentials (username, password) |
| 2 | Go App ← User | HTTPS 200 | Session cookie, user info |
| 3 | Go App → FreeRADIUS | Access-Request | User-Name, User-Password, NAS-IP |
| 4 | Go App ← FreeRADIUS | Access-Accept/Reject | Attributes, Reply-Message |
| 5 | FreeRADIUS → AAA Proxy | HTTPS POST | JSON {username, password, nas_ip} |
| 6 | FreeRADIUS ← AAA Proxy | HTTPS 200 | JSON {result, reply_attributes} |
| 7 | AAA Proxy → Okta | HTTPS POST | JSON {username, password} |
| 8 | AAA Proxy ← Okta | HTTPS 200 | JSON {status, user, groups} |

## Test Credentials
| Username | Password | Role |
|----------|----------|------|
| admin@example.com | SecureAdmin123! | netadmin |
| operator@example.com | SecureOps456! | readonly |
| developer@example.com | SecureDev789! | developer |

## Quick Commands (Using Makefile)

```bash
cd poc

# First-time setup (generates certs, builds, starts)
make setup

# Start/Stop/Restart
make start
make stop
make restart

# Run tests
make test           # All tests
make test-unit      # Unit tests only
make test-auth      # Auth tests only

# View logs
make logs           # All services
make logs-radius    # FreeRADIUS only

# Check status
make status
make health

# Shell access
make shell-radius
make shell-proxy

# Cleanup
make clean          # Stop and remove containers
make clean-all      # Full cleanup including certs

# Help
make help           # Show all commands
```

## Alternative: Shell Scripts

### View Logs
```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f freeradius
```

### Test RadSec (RFC 6614)
```bash
# Test TLS connection to RadSec port
openssl s_client -connect localhost:2083 -CAfile certs/ca/ca.crt
```

### Test Mock Okta API (HTTPS)
```bash
# Health check (with CA cert)
curl --cacert certs/ca/ca.crt https://localhost:443/health

# Or with -k for self-signed certs
curl -k https://localhost:443/health

# Authenticate
curl -k -X POST https://localhost:443/api/v1/authn \
  -H "Content-Type: application/json" \
  -d '{"username":"admin@example.com","password":"SecureAdmin123!"}'
```

### Test AAA Proxy (HTTPS)
```bash
curl -k -X POST https://localhost:8443/radius/auth \
  -H "Content-Type: application/json" \
  -d '{"username":"admin@example.com","password":"SecureAdmin123!","nas_ip":"10.0.0.1"}'
```

### Add New Test User
```bash
curl -k -X POST https://localhost:443/admin/users \
  -H "Content-Type: application/json" \
  -d '{
    "login": "newuser@example.com",
    "password": "NewPassword123!",
    "firstName": "New",
    "lastName": "User",
    "groups": ["NOC"]
  }'
```

### Rebuild After Changes
```bash
docker-compose build --no-cache <service-name>
docker-compose up -d <service-name>
```

## Role Mappings
| Okta Group | Filter-Id | Cisco Priv |
|------------|-----------|------------|
| NetAdmins | netadmin | 15 |
| SecurityTeam | security | 15 |
| NOC | noc | 7 |
| ReadOnlyOps | readonly | 1 |
| Developers | developer | 5 |

## Shared Secrets
| Client | Secret | Note |
|--------|--------|------|
| RadSec | radsec | Fixed per RFC 6614 |
| localhost | testing123 | Legacy UDP only |
| go-app | GoAppRadiusSecret2024! | Go App RADIUS client |
| docker-network | DockerNetworkSecret2024! | Legacy UDP only |

## TLS Configuration
| Component | Min TLS | Max TLS | Cipher Suites | Reference |
|-----------|---------|---------|---------------|-----------|
| All HTTPS | 1.2 | 1.3 | ECDHE + AES-GCM/ChaCha20 | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| RadSec | 1.2 | 1.3 | Per RFC 6614 | [RFC 6614 §2.3](https://datatracker.ietf.org/doc/html/rfc6614#section-2.3) |
| TACACS+ | 1.3 | 1.3 | Per draft | [draft-ietf-opsawg-tacacs-tls13](https://datatracker.ietf.org/doc/draft-ietf-opsawg-tacacs-tls13/) |

## Troubleshooting Quick Fixes

**Services not starting?**
```bash
docker-compose down -v
docker-compose up --build
```

**TLS certificate issues?**
```bash
# Regenerate certificates
rm -rf certs/
./scripts/generate-certs.sh
docker-compose restart
```

**Auth failing?**
```bash
# Check each component (use -k for self-signed certs)
curl -k https://localhost:443/health   # Mock Okta
curl -k https://localhost:8443/health  # AAA Proxy
```

**Container crashing?**
```bash
docker-compose logs <service-name>
```

**Reset to clean state?**
```bash
docker-compose down -v --rmi all
rm -rf certs/
./scripts/start.sh
```

---

## Reference Links

### Quick Links
| Topic | Link |
|-------|------|
| Okta Authentication API | [developer.okta.com/docs/reference/api/authn](https://developer.okta.com/docs/reference/api/authn/) |
| FreeRADIUS rlm_rest | [wiki.freeradius.org/modules/Rlm_rest](https://wiki.freeradius.org/modules/Rlm_rest) |
| RadSec Configuration | [wiki.freeradius.org/config/RadSec](https://wiki.freeradius.org/config/RadSec) |
| Go crypto/tls | [pkg.go.dev/crypto/tls](https://pkg.go.dev/crypto/tls) |
| Docker Compose | [docs.docker.com/compose](https://docs.docker.com/compose/) |

### RFC Quick Reference
| RFC | Topic | Section |
|-----|-------|---------|
| [RFC 2865](https://datatracker.ietf.org/doc/html/rfc2865) | RADIUS Protocol | Full spec |
| [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) | RadSec | §2.3 TLS Requirements |
| [RFC 8907](https://datatracker.ietf.org/doc/html/rfc8907) | TACACS+ | Full spec |
| [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) | TLS 1.3 | §9 Security |
