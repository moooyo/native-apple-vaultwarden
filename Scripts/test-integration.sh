#!/usr/bin/env bash
set -euo pipefail

# Local Vaultwarden integration test harness.
# Spins up a disposable Vaultwarden container (when Docker is available) or targets
# OPENVAULT_INTEGRATION_URL and runs the SwiftPM integration checks.

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

PORT="${OPENVAULT_INTEGRATION_PORT:-18080}"
CONTAINER_NAME="openvault-vw-integration-$$"
STARTED_CONTAINER=0

cleanup() {
  if [[ "$STARTED_CONTAINER" -eq 1 ]]; then
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

if [[ -z "${OPENVAULT_INTEGRATION_URL:-}" ]]; then
  if command -v docker >/dev/null 2>&1; then
    echo "==> Starting disposable Vaultwarden container on 127.0.0.1:${PORT}..."
    docker run -d --name "$CONTAINER_NAME" \
      -p "127.0.0.1:${PORT}:80" \
      -e SIGNUPS_ALLOWED=true \
      -e WEBSOCKET_ENABLED=true \
      -e DOMAIN="http://127.0.0.1:${PORT}" \
      vaultwarden/server:latest >/dev/null
    STARTED_CONTAINER=1
    for _ in $(seq 1 30); do
      if curl -fsS "http://127.0.0.1:${PORT}/alive" >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
    export OPENVAULT_INTEGRATION_URL="http://127.0.0.1:${PORT}"
  else
    echo "OPENVAULT_INTEGRATION_URL not set and docker not available; running offline SwiftPM suite only."
    swift test
    exit 0
  fi
fi

echo "==> Running full SwiftPM suite against $OPENVAULT_INTEGRATION_URL..."
swift test
