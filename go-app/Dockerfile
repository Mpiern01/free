# Go Application Dockerfile
# Sample web application demonstrating RADIUS authentication
FROM golang:1.23-alpine AS builder

# Security: Create non-root user
RUN adduser -D -g '' appuser

WORKDIR /app

# Copy go mod files first for better caching
COPY go.mod ./
RUN go mod download

# Copy source code
COPY *.go ./

# Build with security flags
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o go-app .

# Final stage
FROM alpine:3.20

# Security: Install CA certs and create non-root user
RUN apk --no-cache add ca-certificates tzdata && \
    adduser -D -g '' appuser

WORKDIR /app

# Copy binary
COPY --from=builder /app/go-app /app/go-app

# Copy templates and static files
COPY templates/ /app/templates/
COPY static/ /app/static/

# Set permissions
RUN chown -R appuser:appuser /app

# Use non-root user
USER appuser

# Expose port (HTTPS)
EXPOSE 443

# Environment variables
ENV LISTEN_ADDR=:443 \
    TLS_ENABLED=true \
    TLS_CERT_FILE=/certs/server/go-app.crt \
    TLS_KEY_FILE=/certs/server/go-app.key \
    TLS_CA_FILE=/certs/ca/ca.crt \
    RADIUS_USE_TLS=true \
    RADIUS_SERVER=freeradius:2083 \
    RADIUS_TLS_CERT=/certs/radius/radsec-client.crt \
    RADIUS_TLS_KEY=/certs/radius/radsec-client.key \
    RADIUS_TLS_CA=/certs/ca/ca.crt \
    RADIUS_LEGACY_SERVER=freeradius:1812 \
    RADIUS_SECRET=GoAppRadiusSecret2024! \
    SESSION_SECRET=change-this-in-production-32chars!

# Health check (uses wget with --no-check-certificate for self-signed certs)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-check-certificate --no-verbose --tries=1 --spider https://localhost:443/api/health || exit 1

# Run the application
CMD ["/app/go-app"]

