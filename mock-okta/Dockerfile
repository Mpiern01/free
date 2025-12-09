# Mock Okta Server Dockerfile
# This simulates Okta SaaS for POC testing
FROM golang:1.23-alpine AS builder

# Security: Run as non-root
RUN adduser -D -g '' appuser

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod ./
RUN go mod download

# Copy source code
COPY *.go ./

# Build with security flags
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o mock-okta .

# Final stage - minimal image
FROM alpine:3.20

# Security: Install CA certificates and create non-root user
RUN apk --no-cache add ca-certificates tzdata && \
    adduser -D -g '' appuser

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/mock-okta /app/mock-okta

# Use non-root user
USER appuser

# Expose ports (HTTPS and HTTP fallback)
EXPOSE 443 8081

# Environment variables
ENV LISTEN_ADDR=:443 \
    HTTP_FALLBACK_ADDR=:8081 \
    TLS_ENABLED=true \
    TLS_CERT_FILE=/certs/server/mock-okta.crt \
    TLS_KEY_FILE=/certs/server/mock-okta.key

# Health check (uses HTTP fallback for simplicity)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8081/health || exit 1

# Run the application
CMD ["/app/mock-okta"]

