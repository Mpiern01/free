# Okta AAA Proxy Dockerfile
# Bridges FreeRADIUS to Okta (or Mock Okta) APIs
FROM golang:1.23-alpine AS builder

# Security: Create non-root user at build time
RUN adduser -D -g '' appuser

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod ./
RUN go mod download

# Copy source code
COPY *.go ./

# Build with security flags
# -w -s: strip debug info
# CGO_ENABLED=0: static binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o okta-aaa-proxy .

# Final stage - minimal secure image
FROM alpine:3.20

# Security hardening
RUN apk --no-cache add ca-certificates tzdata && \
    adduser -D -g '' appuser && \
    mkdir -p /certs && \
    chown appuser:appuser /certs

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/okta-aaa-proxy /app/okta-aaa-proxy

# Use non-root user
USER appuser

# Expose ports (HTTPS and HTTP fallback)
EXPOSE 8443 8080

# Environment variables with secure defaults
ENV LISTEN_ADDR=:8443 \
    HTTP_FALLBACK_ADDR=:8080 \
    OKTA_ORG_URL=https://mock-okta:443 \
    TLS_ENABLED=true \
    TLS_CERT_FILE=/certs/server/aaa-proxy.crt \
    TLS_KEY_FILE=/certs/server/aaa-proxy.key \
    TLS_CA_FILE=/certs/ca/ca.crt \
    REQUEST_TIMEOUT=10s \
    RATE_LIMIT_ENABLED=true \
    RATE_LIMIT_RPS=100

# Health check (uses HTTP fallback for simplicity)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Run the application
CMD ["/app/okta-aaa-proxy"]

