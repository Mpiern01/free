# Security Guide - Okta-FreeRADIUS POC

> **Reference Standards:**
> - [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) - Digital Identity Guidelines: Authentication
> - [OWASP Authentication Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
> - [BCP 195](https://www.rfc-editor.org/info/bcp195) - TLS Best Current Practices

## ⚠️ IMPORTANT: POC vs Production Security

This POC is designed for **testing and development only**. It contains intentional security simplifications that **MUST be addressed before production deployment**.

---

## Security Gaps in POC (By Design)

### 1. Authentication Security
| Issue | POC State | Production Requirement |
|-------|-----------|----------------------|
| Password Storage | Plaintext comparison | bcrypt with cost ≥12 |
| Password Transmission | ✅ HTTPS/TLS 1.2+ | HTTPS/TLS 1.3 only |
| Session Tokens | Simple random | Cryptographically secure JWT |
| MFA | Simulated/rejected | Fully implemented |

### 2. Network Security
| Issue | POC State | Production Requirement | Reference |
|-------|-----------|----------------------|-----------|
| TLS | ✅ Enabled (TLS 1.2+) | CA-signed certificates | [BCP 195](https://www.rfc-editor.org/info/bcp195) |
| Certificates | Self-signed (auto-generated) | CA-signed certificates | [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) |
| RadSec | ✅ RFC 6614 compliant (TCP/2083) | Production CA certs | [RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| RADIUS secrets | Example values | 32+ character random secrets | [RFC 2865 §3](https://datatracker.ietf.org/doc/html/rfc2865#section-3) |
| IP restrictions | Permissive (0.0.0.0/0) | Specific IP whitelists | [NIST SP 800-41](https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final) |

### Bidirectional Traffic Security

All communication is **bidirectional** (request → response). Security applies in BOTH directions:

| Connection | Request Security (→) | Response Security (←) |
|------------|----------------------|----------------------|
| User → Go App | TLS 1.2+ encryption, credential protection | TLS 1.2+ encryption, session cookie (HttpOnly, Secure) |
| Go App → FreeRADIUS | mTLS (client cert required), encrypted RADIUS | mTLS, encrypted Access-Accept/Reject + attributes |
| FreeRADIUS → AAA Proxy | TLS 1.2+ encryption, JSON over HTTPS | TLS 1.2+ encryption, JSON response with attributes |
| AAA Proxy → Okta | TLS 1.2+ encryption, API token auth | TLS 1.2+ encryption, sensitive user data |
| Device → FreeRADIUS | mTLS (RFC 6614), encrypted credentials | mTLS, encrypted VSAs and privilege levels |
| Device → TACACS+ | TLS 1.3 (RFC 8907), encrypted auth | TLS 1.3, encrypted auth reply |

**Firewall Requirements:** All ports require **stateful firewall rules** allowing return traffic on established connections.

### 3. Application Security
| Issue | POC State | Production Requirement |
|-------|-----------|----------------------|
| Session secret | Hardcoded | Environment variable/vault |
| Rate limiting | Basic | Advanced with IP tracking |
| Logging | Basic stdout | Centralized, tamper-proof |
| Input validation | Minimal | Comprehensive sanitization |

---

## Production Security Checklist

### Phase 1: Secrets Management
```bash
# Generate RADIUS shared secrets (one per client)
openssl rand -base64 32

# Generate session secrets
openssl rand -hex 64

# Store in secrets manager:
# - HashiCorp Vault
# - AWS Secrets Manager
# - Azure Key Vault
# - GCP Secret Manager
```

### Phase 2: TLS Configuration

1. **Generate certificates** (or use Let's Encrypt):
```bash
./scripts/generate-certs.sh
```

2. **Enable TLS in AAA Proxy:**
```yaml
environment:
  - TLS_ENABLED=true
  - TLS_CERT_FILE=/certs/server.crt
  - TLS_KEY_FILE=/certs/server.key
volumes:
  - ./certs:/certs:ro
```

3. **Update FreeRADIUS REST module:**
```conf
rest okta_auth {
    tls {
        ca_file = /certs/ca/ca.crt
        certificate_file = /certs/freeradius/client.crt
        private_key_file = /certs/freeradius/client.key
        check_cert = yes
        check_cert_cn = no  # Use SANs instead
        tls_min_version = "1.2"
        tls_max_version = "1.3"
    }
    connect_uri = "https://okta-aaa-proxy:8443"
}
```

### Phase 3: Network Hardening

**FreeRADIUS clients.conf - Production Example:**
```conf
# DENY by default - only allow specific clients
client network-core-switch-01 {
    ipaddr = 10.1.1.1
    secret = ${RADIUS_SECRET_CORE_SWITCH}  # From env/vault
    require_message_authenticator = yes
    nas_type = cisco
    limit {
        max_connections = 16
        lifetime = 0
        idle_timeout = 30
    }
}
```

### Phase 4: Audit Logging

**Enable comprehensive logging:**
```go
// In production, log to:
// - Splunk
// - ELK Stack
// - CloudWatch Logs
// - Datadog

type AuditLog struct {
    Timestamp   time.Time
    Action      string
    Username    string
    SourceIP    string
    Result      string
    SessionID   string
    RequestID   string
}
```

---

## RADIUS Security Best Practices

> **References:**
> - [RFC 2865 - RADIUS Protocol](https://datatracker.ietf.org/doc/html/rfc2865)
> - [RFC 6614 - RADIUS over TLS](https://datatracker.ietf.org/doc/html/rfc6614)
> - [FreeRADIUS Security Guide](https://wiki.freeradius.org/guide/Security)

### Shared Secret Requirements
- Minimum 16 characters (recommend 32+) - [RFC 2865 §3](https://datatracker.ietf.org/doc/html/rfc2865#section-3)
- Cryptographically random
- Unique per client
- Rotate every 90 days - [NIST SP 800-57](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
- Never transmit in plaintext

### PAP vs EAP
- **PAP** ([RFC 1334](https://datatracker.ietf.org/doc/html/rfc1334)): Required for Okta integration (password needed server-side)
- **EAP** ([RFC 3748](https://datatracker.ietf.org/doc/html/rfc3748)): More secure but incompatible with REST-based auth
- **Mitigation**: Use TLS/IPsec between client and FreeRADIUS ([RFC 6614](https://datatracker.ietf.org/doc/html/rfc6614))

### Message Authenticator
Always enable for security ([RFC 2869 §5.14](https://datatracker.ietf.org/doc/html/rfc2869#section-5.14)):
```conf
client secure-device {
    require_message_authenticator = yes
}
```

---

## Okta API Security

> **References:**
> - [Okta API Security Best Practices](https://developer.okta.com/docs/concepts/api-access-management/)
> - [Okta Rate Limits](https://developer.okta.com/docs/reference/rate-limits/)
> - [Okta TLS Requirements](https://developer.okta.com/docs/reference/tls/)

### Token Management
```bash
# Use limited-scope tokens
# Minimum required:
# - okta.users.read
# - okta.groups.read

# Never use admin tokens in production
# Rotate tokens every 30 days
```
Reference: [Okta API Tokens](https://developer.okta.com/docs/guides/create-an-api-token/main/)

### API Rate Limiting
Okta enforces [rate limits](https://developer.okta.com/docs/reference/rate-limits/). Handle gracefully:
```go
if resp.StatusCode == 429 {
    retryAfter := resp.Header.Get("Retry-After")
    // Implement exponential backoff
}
```
Reference: [Okta Error Codes](https://developer.okta.com/docs/reference/error-codes/)

---

## Container Security

> **References:**
> - [Docker Security Best Practices](https://docs.docker.com/develop/security-best-practices/)
> - [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
> - [OWASP Docker Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)

### Dockerfile Best Practices (Already Implemented)
- ✅ Multi-stage builds - [Docker Multi-stage Builds](https://docs.docker.com/build/building/multi-stage/)
- ✅ Non-root user - [Docker User Namespaces](https://docs.docker.com/engine/security/userns-remap/)
- ✅ Minimal base image (Alpine) - [Alpine Linux](https://alpinelinux.org/)
- ✅ No secrets in images - [Docker Secrets](https://docs.docker.com/engine/swarm/secrets/)
- ✅ Health checks - [Docker Healthcheck](https://docs.docker.com/reference/dockerfile/#healthcheck)

### Runtime Security
```yaml
# docker-compose.yml additions for production
services:
  okta-aaa-proxy:
    security_opt:
      - no-new-privileges:true
    read_only: true
    cap_drop:
      - ALL
    tmpfs:
      - /tmp
```

---

## Monitoring & Alerting

### Key Metrics to Monitor
1. Authentication failure rate
2. Response latency (P95, P99)
3. Error rates by type
4. Rate limit triggers
5. Certificate expiration

### Alert Thresholds
| Metric | Warning | Critical |
|--------|---------|----------|
| Auth failure rate | >5% | >10% |
| P99 latency | >2s | >5s |
| Error rate | >1% | >5% |
| Cert expiry | 30 days | 7 days |

---

## Incident Response

### Authentication Compromise
1. Rotate all RADIUS shared secrets immediately
2. Revoke Okta API tokens
3. Review audit logs
4. Force password reset for affected users
5. Enable MFA for all accounts

### Service Compromise
1. Isolate affected containers
2. Capture forensic evidence
3. Deploy from known-good images
4. Rotate all secrets
5. Review access logs

---

## Compliance Considerations

| Standard | Key Requirements | Reference |
|----------|-----------------|-----------|
| SOC 2 | Audit logging, access controls, encryption | [AICPA SOC 2](https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/sorhome) |
| PCI DSS | Network segmentation, strong crypto, key management | [PCI DSS v4.0](https://www.pcisecuritystandards.org/document_library/) |
| HIPAA | Audit trails, access controls, encryption | [HHS HIPAA](https://www.hhs.gov/hipaa/for-professionals/security/index.html) |
| GDPR | Data minimization, consent, right to erasure | [GDPR Official](https://gdpr.eu/) |

---

## Security Contacts

For security issues:
- Internal: security@yourcompany.com
- Vendor (Okta): [Okta Security](https://www.okta.com/security/)

---

## Reference Links

### Security Standards
| Standard | Link |
|----------|------|
| NIST SP 800-63B (Authentication) | [pages.nist.gov/800-63-3/sp800-63b.html](https://pages.nist.gov/800-63-3/sp800-63b.html) |
| NIST SP 800-57 (Key Management) | [csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final) |
| OWASP Top 10 | [owasp.org/Top10](https://owasp.org/Top10/) |
| CIS Controls | [cisecurity.org/controls](https://www.cisecurity.org/controls) |

### Protocol RFCs
| RFC | Title | Link |
|-----|-------|------|
| RFC 2865 | RADIUS Protocol | [datatracker.ietf.org/doc/html/rfc2865](https://datatracker.ietf.org/doc/html/rfc2865) |
| RFC 6614 | RADIUS over TLS (RadSec) | [datatracker.ietf.org/doc/html/rfc6614](https://datatracker.ietf.org/doc/html/rfc6614) |
| RFC 8446 | TLS 1.3 | [datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446) |
| RFC 8907 | TACACS+ Protocol | [datatracker.ietf.org/doc/html/rfc8907](https://datatracker.ietf.org/doc/html/rfc8907) |
| BCP 195 | TLS Best Practices | [rfc-editor.org/info/bcp195](https://www.rfc-editor.org/info/bcp195) |

### Vendor Security Documentation
| Vendor | Link |
|--------|------|
| Okta Security | [okta.com/security](https://www.okta.com/security/) |
| Okta TLS Requirements | [developer.okta.com/docs/reference/tls](https://developer.okta.com/docs/reference/tls/) |
| FreeRADIUS Security | [wiki.freeradius.org/guide/Security](https://wiki.freeradius.org/guide/Security) |
| Docker Security | [docs.docker.com/engine/security](https://docs.docker.com/engine/security/) |
| Go Security | [go.dev/security](https://go.dev/security/) |
