# Cybrient agent image.
#
# This is the *app* image — it runs the agent/CLI/API. Tool execution
# happens in sibling containers using the cybrient-sandbox image (built
# from containers/), reached through the host's Docker socket.
#
# Build:  docker build -t cybrient:latest .
# Run:    docker run --rm -e GEMINI_API_KEY=... -v "$PWD/data:/data" \
#           -v /var/run/docker.sock:/var/run/docker.sock \
#           cybrient:latest scan --target http://target.local
FROM python:3.12-slim

LABEL maintainer="Cybrient Security"
LABEL description="Cybrient autonomous AI penetration testing agent"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: some dependencies may resolve VCS refs; curl/ca-certificates: HTTPS
# and container healthchecks.
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Editable install keeps datasets/ resolvable via __file__ (ml/ and
# payloads/ locate the corpus relative to the source tree), so the image
# carries the full source checkout rather than site-packages copies.
COPY . .

# Install with dependencies, then Chromium for DOM-based checks.
# --with-deps needs root, so this happens before the USER switch.
RUN pip install --no-cache-dir -e ".[docker,reports,ml]" \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# Non-root runtime. /app is writable so the ML classifier can train/cache
# models under ml/models on first use; /data is the mounted volume for
# reports and scan state (reports are written to the process cwd).
RUN groupadd -r cybrient && useradd -r -g cybrient -m cybrient \
    && mkdir -p /data \
    && chown -R cybrient:cybrient /app /data

USER cybrient
WORKDIR /data

ENTRYPOINT ["cybrient"]
CMD ["--help"]
