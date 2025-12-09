# TACACS+ Server Dockerfile
# ============================================================================
# TACACS+ server with PAM integration to FreeRADIUS
# ============================================================================

FROM ubuntu:22.04

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive

# Install required packages
RUN apt-get update && apt-get install -y \
    tacacs+ \
    libpam-radius-auth \
    netcat-openbsd \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create log directory
RUN mkdir -p /var/log/tac_plus && \
    chown root:root /var/log/tac_plus

# Copy configuration files
COPY tac_plus.conf /etc/tacacs+/tac_plus.conf
COPY pam_radius_auth.conf /etc/pam_radius_auth.conf
COPY pam.d/tacplus /etc/pam.d/tacplus

# Set permissions
RUN chmod 600 /etc/tacacs+/tac_plus.conf && \
    chmod 600 /etc/pam_radius_auth.conf && \
    chmod 644 /etc/pam.d/tacplus

# Expose TACACS+ port
EXPOSE 49

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD nc -z localhost 49 || exit 1

# Start TACACS+ daemon in foreground
CMD ["tac_plus", "-C", "/etc/tacacs+/tac_plus.conf", "-G", "-d", "16"]

