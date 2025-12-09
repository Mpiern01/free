# FreeRADIUS Docker Configuration
# ============================================================================
# FreeRADIUS 3.x with REST module for Okta integration
# Supports both legacy RADIUS (UDP/1812) and RadSec (TCP/2083) per RFC 6614
# ============================================================================

FROM freeradius/freeradius-server:3.2.3

# Install additional packages
RUN apt-get update && apt-get install -y \
    curl \
    jq \
    netcat-openbsd \
    openssl \
    && rm -rf /var/lib/apt/lists/*

# Create configuration directories
RUN mkdir -p /etc/freeradius/3.0/mods-enabled \
    && mkdir -p /etc/freeradius/3.0/sites-enabled \
    && mkdir -p /etc/freeradius/3.0/policy.d \
    && mkdir -p /etc/freeradius/3.0/certs \
    && mkdir -p /certs/radius \
    && mkdir -p /certs/ca \
    && mkdir -p /certs/dh

# Copy custom configuration files
COPY config/radiusd.conf /etc/freeradius/3.0/radiusd.conf
COPY config/clients.conf /etc/freeradius/3.0/clients.conf
COPY config/users /etc/freeradius/3.0/users
COPY config/mods-available/rest /etc/freeradius/3.0/mods-available/rest
COPY config/sites-available/default /etc/freeradius/3.0/sites-available/default
COPY config/sites-available/radsec /etc/freeradius/3.0/sites-available/radsec

# Enable REST module
RUN ln -sf /etc/freeradius/3.0/mods-available/rest /etc/freeradius/3.0/mods-enabled/rest

# Enable default site (legacy RADIUS over UDP)
RUN ln -sf /etc/freeradius/3.0/sites-available/default /etc/freeradius/3.0/sites-enabled/default

# Enable RadSec site (RFC 6614 - RADIUS over TLS)
RUN ln -sf /etc/freeradius/3.0/sites-available/radsec /etc/freeradius/3.0/sites-enabled/radsec

# Enable other required modules
RUN ln -sf /etc/freeradius/3.0/mods-available/always /etc/freeradius/3.0/mods-enabled/always \
    && ln -sf /etc/freeradius/3.0/mods-available/attr_filter /etc/freeradius/3.0/mods-enabled/attr_filter \
    && ln -sf /etc/freeradius/3.0/mods-available/preprocess /etc/freeradius/3.0/mods-enabled/preprocess \
    && ln -sf /etc/freeradius/3.0/mods-available/pap /etc/freeradius/3.0/mods-enabled/pap \
    && ln -sf /etc/freeradius/3.0/mods-available/chap /etc/freeradius/3.0/mods-enabled/chap \
    && ln -sf /etc/freeradius/3.0/mods-available/detail /etc/freeradius/3.0/mods-enabled/detail \
    && ln -sf /etc/freeradius/3.0/mods-available/expr /etc/freeradius/3.0/mods-enabled/expr

# Set proper permissions
RUN chown -R freerad:freerad /etc/freeradius/3.0

# Health check script
COPY scripts/healthcheck.sh /usr/local/bin/healthcheck.sh
RUN chmod +x /usr/local/bin/healthcheck.sh

# Expose RADIUS ports
# 1812/udp - Legacy RADIUS Authentication
# 1813/udp - Legacy RADIUS Accounting
# 2083/tcp - RadSec (RFC 6614) - RADIUS over TLS
EXPOSE 1812/udp 1813/udp 2083/tcp

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD /usr/local/bin/healthcheck.sh

# Run in foreground with debug output
CMD ["freeradius", "-X"]

