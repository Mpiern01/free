# Production Deployment Guide

> **Complete step-by-step guide for deploying centralized FreeRADIUS-Okta authentication at enterprise scale with full security.**

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Okta Configuration](#2-okta-configuration)
3. [Certificate Infrastructure](#3-certificate-infrastructure)
4. [FreeRADIUS Deployment](#4-freeradius-deployment)
5. [AAA Proxy Deployment](#5-aaa-proxy-deployment)
6. [Network Device Configuration](#6-network-device-configuration)
7. [Monitoring & Alerting](#7-monitoring--alerting)
8. [Security Hardening](#8-security-hardening)
9. [Scaling Considerations](#9-scaling-considerations)
10. [Disaster Recovery](#10-disaster-recovery)
11. [Compliance Checklist](#11-compliance-checklist)
12. [Reference Links](#12-reference-links)

---

## 1. Prerequisites

### Infrastructure Requirements

| Component | Minimum | Recommended | Notes |
|-----------|---------|-------------|-------|
| FreeRADIUS Servers | 2 | 4+ | HA pair per region |
| AAA Proxy Servers | 2 | 4+ | Behind load balancer |
| Okta Tenant | 1 | 1 | Production tenant |
| HSM | - | Yes | For key management |
| Load Balancer | 1 | 2 | HAProxy, F5, AWS ALB |

### Software Versions

| Software | Version | Documentation |
|----------|---------|---------------|
| FreeRADIUS | 3.2.x | [freeradius.org/releases](https://freeradius.org/releases/) |
| Go | 1.21+ | [go.dev/dl](https://go.dev/dl/) |
| Docker | 24.0+ | [docs.docker.com/get-docker](https://docs.docker.com/get-docker/) |
| Kubernetes | 1.28+ | [kubernetes.io/docs](https://kubernetes.io/docs/home/) (optional) |

### Network Requirements (Bidirectional)

All connections are **bidirectional** (request → response). Configure **stateful firewall rules**:

| Port | Protocol | Source | Destination | Direction | Request | Response |
|------|----------|--------|-------------|-----------|---------|----------|
| 2083/TCP | RadSec | Network Devices | FreeRADIUS | ↔ | Access-Request | Access-Accept/Reject |
| 1812/UDP | RADIUS | Legacy Devices | FreeRADIUS | ↔ | Access-Request | Access-Accept/Reject |
| 1813/UDP | RADIUS | Network Devices | FreeRADIUS | ↔ | Acct-Request | Acct-Response |
| 49/TCP | TACACS+ | Network Devices | TACACS+ | ↔ | AUTHEN START | AUTHEN REPLY |
| 443/TCP | HTTPS | AAA Proxy | Okta | ↔ | POST /api/v1/authn | JSON response |
| 8443/TCP | HTTPS | FreeRADIUS | AAA Proxy | ↔ | POST /radius/auth | JSON response |

**Note:** Stateful firewalls automatically allow return traffic. For stateless ACLs, ensure both directions are permitted.

---

## 2. Okta Configuration

### Step 2.1: Create Okta API Token

1. Log in to [Okta Admin Console](https://developer.okta.com/login/)
2. Navigate to **Security → API → Tokens**
3. Click **Create Token**
4. Name: `FreeRADIUS-AAA-Proxy`
5. Copy and securely store the token

**Reference:** [Create an API Token](https://developer.okta.com/docs/guides/create-an-api-token/main/)

### Step 2.2: Create Groups for Role Mapping

Create groups that map to network device privilege levels:

| Okta Group | Description | RADIUS Privilege Level |
|------------|-------------|------------------------|
| `NetAdmins` | Full network access | 15 |
| `NetOperators` | Read-write access | 7 |
| `NetReadOnly` | Read-only access | 1 |
| `SecurityTeam` | Security audit access | 10 |

**Steps:**
1. Navigate to **Directory → Groups**
2. Click **Add Group**
3. Create each group with appropriate description

**Reference:** [Manage Groups](https://help.okta.com/en-us/content/topics/users-groups-profiles/usgp-about-groups.htm)

### Step 2.3: Configure Rate Limits

Review and adjust rate limits for your expected authentication volume:

| Endpoint | Default Limit | Recommended |
|----------|---------------|-------------|
| `/api/v1/authn` | 50/sec | Increase if needed |
| `/api/v1/users` | 100/sec | Usually sufficient |

**Reference:** [Okta Rate Limits](https://developer.okta.com/docs/reference/rate-limits/)

### Step 2.4: Configure TLS Requirements

Okta requires TLS 1.2 minimum. Verify your clients support:
- TLS 1.2 or TLS 1.3
- Strong cipher suites (ECDHE + AES-GCM)

**Reference:** [Okta TLS Requirements](https://developer.okta.com/docs/reference/tls/)

---

## 3. Certificate Infrastructure

### Step 3.1: Choose Certificate Strategy

| Option | Pros | Cons | Use Case |
|--------|------|------|----------|
| Public CA | Trusted by default | Cost, complexity | External facing |
| Private CA | Control, cost | Requires distribution | Internal only |
| HSM-backed | Highest security | Complexity | Compliance required |

**Recommended:** Private CA with HSM for production.

### Step 3.2: Create Certificate Authority

#### Option A: Using OpenSSL

```bash
# Create CA directory structure
mkdir -p /etc/pki/radius-ca/{certs,crl,newcerts,private}
chmod 700 /etc/pki/radius-ca/private
touch /etc/pki/radius-ca/index.txt
echo 1000 > /etc/pki/radius-ca/serial

# Generate CA private key (4096-bit RSA per NIST SP 800-57)
openssl genrsa -aes256 -out /etc/pki/radius-ca/private/ca.key 4096
chmod 400 /etc/pki/radius-ca/private/ca.key

# Generate CA certificate (10 year validity)
openssl req -config ca.conf -key /etc/pki/radius-ca/private/ca.key \
  -new -x509 -days 3650 -sha256 -extensions v3_ca \
  -out /etc/pki/radius-ca/certs/ca.crt \
  -subj "/C=US/ST=State/L=City/O=Organization/OU=Security/CN=RADIUS-CA"
```

#### Option B: Using HashiCorp Vault PKI

```bash
# Enable PKI secrets engine
vault secrets enable pki
vault secrets tune -max-lease-ttl=87600h pki

# Generate root CA
vault write pki/root/generate/internal \
  common_name="RADIUS Root CA" \
  ttl=87600h

# Configure CA URLs
vault write pki/config/urls \
  issuing_certificates="https://vault.example.com:8200/v1/pki/ca" \
  crl_distribution_points="https://vault.example.com:8200/v1/pki/crl"
```

**Reference:** [HashiCorp Vault PKI](https://developer.hashicorp.com/vault/docs/secrets/pki)

### Step 3.3: Generate Server Certificates

```bash
# FreeRADIUS RadSec certificate
openssl req -new -nodes -keyout radsec-server.key \
  -out radsec-server.csr \
  -subj "/C=US/O=Organization/OU=Network/CN=radius.example.com"

# Sign with CA
openssl x509 -req -in radsec-server.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out radsec-server.crt -days 365 -sha256 \
  -extfile <(echo "subjectAltName=DNS:radius.example.com,DNS:radius")
```

### Step 3.4: Generate Client Certificates (mTLS)

For RadSec, each client needs a certificate:

```bash
# Network device client certificate
openssl req -new -nodes -keyout switch01.key \
  -out switch01.csr \
  -subj "/C=US/O=Organization/OU=Network/CN=switch01.example.com"

openssl x509 -req -in switch01.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out switch01.crt -days 365 -sha256
```

### Step 3.5: Distribute Certificates

| Certificate | Distribution Method | Storage Location |
|-------------|---------------------|------------------|
| CA cert | Config management (Ansible) | `/etc/raddb/certs/ca.crt` |
| Server cert | Secrets manager | `/etc/raddb/certs/server.crt` |
| Server key | Secrets manager (encrypted) | `/etc/raddb/certs/server.key` |
| Client certs | Per-device deployment | Device trust store |

---

## 4. FreeRADIUS Deployment

### Step 4.1: Install FreeRADIUS

#### RHEL/CentOS

```bash
# Enable EPEL repository
sudo dnf install epel-release
sudo dnf install freeradius freeradius-utils freeradius-rest
```

#### Ubuntu/Debian

```bash
sudo apt update
sudo apt install freeradius freeradius-utils freeradius-rest
```

#### Docker

```bash
docker pull freeradius/freeradius-server:latest
```

**Reference:** [FreeRADIUS Installation](https://wiki.freeradius.org/guide/Getting-Started)

### Step 4.2: Configure rlm_rest Module

Edit `/etc/raddb/mods-available/rest`:

```conf
# Reference: https://wiki.freeradius.org/modules/Rlm_rest
rest okta_auth {
    tls {
        ca_file = /etc/raddb/certs/ca.crt
        certificate_file = /etc/raddb/certs/client.crt
        private_key_file = /etc/raddb/certs/client.key
        check_cert = yes
        check_cert_cn = yes
        tls_min_version = "1.2"
    }

    connect_uri = "https://aaa-proxy.example.com:8443"
    connect_timeout = 4.0

    authorize {
        uri = "${..connect_uri}/radius/auth"
        method = 'post'
        body = 'json'
        data = '{"username": "%{User-Name}", "password": "%{User-Password}", "nas_ip": "%{NAS-IP-Address}"}'
        tls = ${..tls}
    }

    authenticate {
        uri = "${..connect_uri}/radius/auth"
        method = 'post'
        body = 'json'
        data = '{"username": "%{User-Name}", "password": "%{User-Password}", "nas_ip": "%{NAS-IP-Address}"}'
        tls = ${..tls}
    }

    pool {
        start = 5
        min = 3
        max = 32
        spare = 3
        uses = 0
        retry_delay = 30
        lifetime = 0
        idle_timeout = 60
    }
}
```

### Step 4.3: Configure RadSec (RFC 6614)

Edit `/etc/raddb/sites-available/radsec`:

```conf
# Reference: https://datatracker.ietf.org/doc/html/rfc6614
listen {
    type = auth
    ipaddr = *
    port = 2083
    proto = tcp

    tls {
        private_key_file = /etc/raddb/certs/radsec-server.key
        certificate_file = /etc/raddb/certs/radsec-server.crt
        ca_file = /etc/raddb/certs/ca.crt
        dh_file = /etc/raddb/certs/dh4096.pem
        require_client_cert = yes
        tls_min_version = "1.2"
        tls_max_version = "1.3"
        cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
    }
}
```

Enable the site:

```bash
cd /etc/raddb/sites-enabled
ln -s ../sites-available/radsec radsec
systemctl restart freeradius
```

### Step 4.4: Configure Clients

Edit `/etc/raddb/clients.conf`:

```conf
# Reference: https://wiki.freeradius.org/config/Clients

# RadSec clients (certificate-based auth)
client radsec-clients {
    ipaddr = 0.0.0.0/0
    proto = tls
    virtual_server = radsec
    # Secret is "radsec" for TLS per RFC 6614
    secret = radsec
    require_message_authenticator = yes
}

# Legacy RADIUS clients (shared secret)
client cisco-core-switch {
    ipaddr = 10.0.1.1
    secret = "$(cat /etc/raddb/secrets/cisco-core.secret)"
    shortname = core-sw-01
    nastype = cisco
    require_message_authenticator = yes
}
```

### Step 4.5: Test FreeRADIUS

```bash
# Debug mode
freeradius -X

# Test authentication
radtest admin@example.com password localhost 0 testing123
```

---

## 5. AAA Proxy Deployment

### Step 5.1: Build and Deploy

#### Using Docker

```bash
# Build
docker build -t aaa-proxy:latest ./okta-aaa-proxy

# Run
docker run -d \
  --name aaa-proxy \
  -p 8443:8443 \
  -e OKTA_ORG_URL=https://yourorg.okta.com \
  -e OKTA_API_TOKEN_FILE=/secrets/okta-token \
  -e TLS_CERT_FILE=/certs/server.crt \
  -e TLS_KEY_FILE=/certs/server.key \
  -v /etc/aaa-proxy/certs:/certs:ro \
  -v /etc/aaa-proxy/secrets:/secrets:ro \
  aaa-proxy:latest
```

#### Using Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: aaa-proxy
spec:
  replicas: 3
  selector:
    matchLabels:
      app: aaa-proxy
  template:
    metadata:
      labels:
        app: aaa-proxy
    spec:
      containers:
      - name: aaa-proxy
        image: aaa-proxy:latest
        ports:
        - containerPort: 8443
        env:
        - name: OKTA_ORG_URL
          value: "https://yourorg.okta.com"
        - name: OKTA_API_TOKEN
          valueFrom:
            secretKeyRef:
              name: okta-secrets
              key: api-token
        volumeMounts:
        - name: certs
          mountPath: /certs
          readOnly: true
      volumes:
      - name: certs
        secret:
          secretName: aaa-proxy-certs
```

### Step 5.2: Configure Secrets Management

#### HashiCorp Vault

```bash
# Store Okta API token
vault kv put secret/aaa-proxy/okta token="your-okta-api-token"

# Store RADIUS shared secrets
vault kv put secret/aaa-proxy/radius/cisco-core secret="strong-random-secret"
```

#### AWS Secrets Manager

```bash
aws secretsmanager create-secret \
  --name "aaa-proxy/okta-token" \
  --secret-string "your-okta-api-token"
```

**Reference:** [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)

### Step 5.3: Configure Load Balancing

#### HAProxy Configuration

```conf
frontend aaa-proxy-frontend
    bind *:8443 ssl crt /etc/haproxy/certs/aaa-proxy.pem
    default_backend aaa-proxy-backend

backend aaa-proxy-backend
    balance roundrobin
    option httpchk GET /health
    http-check expect status 200
    server aaa-proxy-1 10.0.1.10:8443 check ssl verify required ca-file /etc/haproxy/ca.crt
    server aaa-proxy-2 10.0.1.11:8443 check ssl verify required ca-file /etc/haproxy/ca.crt
```

---

## 6. Network Device Configuration

### Cisco IOS/IOS-XE

```cisco
! Reference: https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book.html

! Configure AAA
aaa new-model
aaa authentication login default group radius local
aaa authorization exec default group radius local
aaa accounting exec default start-stop group radius

! Configure RADIUS server (legacy)
radius server FREERADIUS-1
 address ipv4 10.0.1.100 auth-port 1812 acct-port 1813
 key 7 <encrypted-key>
 timeout 5
 retransmit 2

! Configure RadSec (if supported)
radius server FREERADIUS-TLS
 address ipv4 10.0.1.100 auth-port 2083
 tls connectiontimeout 5
 tls trustpoint RADIUS-CA
```

### Juniper Junos

```junos
# Reference: https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/radius-authentication.html

set system authentication-order [radius password]
set system radius-server 10.0.1.100 secret "<secret>"
set system radius-server 10.0.1.100 port 1812
set system radius-server 10.0.1.100 accounting-port 1813
set system radius-server 10.0.1.100 timeout 5
set system radius-server 10.0.1.100 retry 2

set system login class network-admin permissions all
set system login user remote full-name "Remote User"
set system login user remote class network-admin
```

### Arista EOS

```arista
! Reference: https://www.arista.com/en/um-eos/eos-radius

aaa authentication login default group radius local
aaa authorization exec default group radius local
aaa accounting exec default start-stop group radius

radius-server host 10.0.1.100 key <secret>
radius-server timeout 5
radius-server retransmit 2
```

---

## 7. Monitoring & Alerting

### Step 7.1: Prometheus Metrics

AAA Proxy exposes metrics at `/metrics`:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'aaa-proxy'
    static_configs:
      - targets: ['aaa-proxy-1:8443', 'aaa-proxy-2:8443']
    tls_config:
      ca_file: /etc/prometheus/ca.crt
    scheme: https
```

### Step 7.2: Key Metrics to Monitor

| Metric | Alert Threshold | Action |
|--------|-----------------|--------|
| `auth_success_total` | Drop > 20% | Investigate |
| `auth_failure_total` | Spike > 5x normal | Possible attack |
| `auth_latency_seconds` | P99 > 2s | Scale or investigate |
| `okta_api_errors_total` | Any | Check Okta status |
| `tls_handshake_failures` | Any | Certificate issue |

### Step 7.3: Grafana Dashboard

Import the provided dashboard: `monitoring/grafana-dashboard.json`

### Step 7.4: Alerting Rules

```yaml
# alertmanager rules
groups:
- name: aaa-proxy
  rules:
  - alert: HighAuthFailureRate
    expr: rate(auth_failure_total[5m]) > 10
    for: 2m
    labels:
      severity: warning
    annotations:
      summary: "High authentication failure rate"

  - alert: OktaAPIErrors
    expr: increase(okta_api_errors_total[5m]) > 0
    for: 1m
    labels:
      severity: critical
    annotations:
      summary: "Okta API errors detected"
```

---

## 8. Security Hardening

### Step 8.1: Secrets Management

**Never store secrets in code or configuration files.**

| Secret Type | Storage Solution | Reference |
|-------------|-----------------|-----------|
| Okta API Token | HashiCorp Vault | [Vault KV Secrets](https://developer.hashicorp.com/vault/docs/secrets/kv) |
| RADIUS Shared Secrets | HashiCorp Vault | Per-device secrets |
| TLS Private Keys | HSM or Vault | [Vault PKI](https://developer.hashicorp.com/vault/docs/secrets/pki) |
| Database Credentials | AWS Secrets Manager | [Secrets Manager](https://docs.aws.amazon.com/secretsmanager/) |

### Step 8.2: Password Hashing

Replace plaintext password comparison with bcrypt:

```go
import "golang.org/x/crypto/bcrypt"

// Hash password before storage
hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

// Verify password (constant-time)
err = bcrypt.CompareHashAndPassword(hash, []byte(password))
```

**Reference:** [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

### Step 8.3: Network Security

```yaml
# Network policy (Kubernetes)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: aaa-proxy-network-policy
spec:
  podSelector:
    matchLabels:
      app: aaa-proxy
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: freeradius
    ports:
    - port: 8443
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
    ports:
    - port: 443  # Okta only
```

### Step 8.4: Audit Logging

Configure structured JSON logging:

```go
type AuditEvent struct {
    Timestamp   string `json:"timestamp"`
    RequestID   string `json:"request_id"`
    EventType   string `json:"event_type"`
    Username    string `json:"username"`
    SourceIP    string `json:"source_ip"`
    NASIP       string `json:"nas_ip"`
    Result      string `json:"result"`
    Duration    int64  `json:"duration_ms"`
}
```

Forward to SIEM:
- Splunk: [Splunk HTTP Event Collector](https://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector)
- Elastic: [Elastic Beats](https://www.elastic.co/beats/)
- Datadog: [Datadog Logs](https://docs.datadoghq.com/logs/)

---

## 9. Scaling Considerations

### Horizontal Scaling

| Component | Strategy | Max per Instance |
|-----------|----------|------------------|
| FreeRADIUS | Load balancer with health checks | ~10,000 auth/sec |
| AAA Proxy | Kubernetes HPA | ~5,000 auth/sec |
| TACACS+ | Active-passive | ~1,000 auth/sec |

### Geographic Distribution

```
                    ┌─────────────────┐
                    │   Global LB     │
                    └────────┬────────┘
           ┌─────────────────┼─────────────────┐
           │                 │                 │
    ┌──────▼──────┐   ┌──────▼──────┐   ┌──────▼──────┐
    │ US-East     │   │ US-West     │   │ EU-West     │
    │ FreeRADIUS  │   │ FreeRADIUS  │   │ FreeRADIUS  │
    │ + AAA Proxy │   │ + AAA Proxy │   │ + AAA Proxy │
    └─────────────┘   └─────────────┘   └─────────────┘
           │                 │                 │
           └─────────────────┼─────────────────┘
                             │
                    ┌────────▼────────┐
                    │   Okta         │
                    │   (Global)     │
                    └─────────────────┘
```

### Caching

Consider caching for:
- User group memberships (5-minute TTL)
- Authentication decisions (short TTL, security trade-off)

---

## 10. Disaster Recovery

### Backup Requirements

| Item | Frequency | Retention | Storage |
|------|-----------|-----------|---------|
| Configurations | Daily | 90 days | S3/GCS |
| Certificates | On change | Forever | Vault |
| Audit logs | Real-time | 7 years | SIEM |

### Failover Procedure

1. **Monitor** health endpoints continuously
2. **Detect** failure via load balancer health checks
3. **Failover** automatic via LB (< 30 seconds)
4. **Alert** operations team
5. **Investigate** root cause

### Recovery Time Objectives

| Scenario | RTO | RPO |
|----------|-----|-----|
| Single server failure | < 30 seconds | 0 |
| Regional failure | < 5 minutes | 0 |
| Okta outage | N/A (external) | Local cache |
| Certificate expiry | 1 hour | 0 |

---

## 11. Compliance Checklist

### SOC 2 Type II

| Control | Implementation | Evidence |
|---------|----------------|----------|
| Access Control | Okta MFA, RBAC | Okta logs |
| Audit Logging | Structured JSON to SIEM | SIEM retention |
| Encryption | TLS 1.2+ everywhere | Certificate inventory |
| Change Management | Git, CI/CD | Git history |

### PCI DSS v4.0

| Requirement | Implementation |
|-------------|----------------|
| 1.3 | Network segmentation |
| 2.2 | Hardened configurations |
| 4.1 | TLS 1.2+ for all connections |
| 8.3 | Strong authentication (Okta MFA) |
| 10.2 | Audit logging |

### HIPAA

| Requirement | Implementation |
|-------------|----------------|
| Access Controls | Okta RBAC |
| Audit Controls | SIEM integration |
| Transmission Security | TLS 1.2+ |

---

## 12. Reference Links

### Official Documentation

| Resource | URL |
|----------|-----|
| Okta Developer | https://developer.okta.com/docs/ |
| Okta Authentication API | https://developer.okta.com/docs/reference/api/authn/ |
| Okta Rate Limits | https://developer.okta.com/docs/reference/rate-limits/ |
| FreeRADIUS Documentation | https://freeradius.org/documentation/ |
| FreeRADIUS Wiki | https://wiki.freeradius.org/ |
| FreeRADIUS rlm_rest | https://wiki.freeradius.org/modules/Rlm_rest |
| FreeRADIUS RadSec | https://wiki.freeradius.org/config/RadSec |
| HashiCorp Vault | https://developer.hashicorp.com/vault/docs |
| Kubernetes | https://kubernetes.io/docs/home/ |

### RFC Standards

| RFC | Title | URL |
|-----|-------|-----|
| RFC 2865 | RADIUS Protocol | https://datatracker.ietf.org/doc/html/rfc2865 |
| RFC 2866 | RADIUS Accounting | https://datatracker.ietf.org/doc/html/rfc2866 |
| RFC 6614 | RADIUS over TLS (RadSec) | https://datatracker.ietf.org/doc/html/rfc6614 |
| RFC 8907 | TACACS+ Protocol | https://datatracker.ietf.org/doc/html/rfc8907 |
| RFC 8446 | TLS 1.3 | https://datatracker.ietf.org/doc/html/rfc8446 |
| BCP 195 | TLS Best Practices | https://www.rfc-editor.org/info/bcp195 |

### Security Standards

| Standard | URL |
|----------|-----|
| NIST SP 800-57 | https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final |
| NIST SP 800-63B | https://pages.nist.gov/800-63-3/sp800-63b.html |
| OWASP Top 10 | https://owasp.org/Top10/ |
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks |
| SOC 2 | https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/sorhome |
| PCI DSS | https://www.pcisecuritystandards.org/document_library/ |

### Vendor Documentation

| Vendor | Documentation |
|--------|---------------|
| Cisco AAA | https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book.html |
| Juniper RADIUS | https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/radius-authentication.html |
| Arista EOS | https://www.arista.com/en/um-eos/eos-radius |

---

## Summary

This guide provides a complete roadmap for deploying centralized FreeRADIUS-Okta authentication at enterprise scale. Key takeaways:

1. **Use proper PKI** - CA-signed certificates, HSM where possible
2. **Secrets management** - HashiCorp Vault or equivalent
3. **High availability** - Multiple servers per region
4. **Monitoring** - Prometheus + Grafana + alerting
5. **Compliance** - Audit logging, TLS everywhere, access controls

For questions, contact the Security Engineering Team.


