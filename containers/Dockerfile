FROM python:3.12-slim

LABEL maintainer="Cybrient Security"
LABEL description="Cybrient Pentesting Agent Sandbox Environment"

# Install system packages for security testing
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    nmap \
    nikto \
    netcat-openbsd \
    dnsutils \
    whois \
    git \
    jq \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd -r cybrient && useradd -r -g cybrient -m -s /bin/bash cybrient

# Set working directory
WORKDIR /workspace

# Copy and install Python requirements
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# Copy entrypoint
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Set ownership
RUN chown -R cybrient:cybrient /workspace

# Security: drop all capabilities by default
# Network access is controlled at runtime via --network=none
USER cybrient

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["bash"]
