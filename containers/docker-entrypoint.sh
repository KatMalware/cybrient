#!/bin/bash
set -e

# Default timeout 60s if not specified via environment variable
TIMEOUT=${EXECUTION_TIMEOUT:-60}

# Setup workspace if necessary (currently just ensuring we are in /workspace)
cd /workspace

# Execute the provided command with a timeout to capture stdout/stderr safely
# timeout will kill the process if it exceeds the specified duration
timeout ${TIMEOUT}s "$@"
