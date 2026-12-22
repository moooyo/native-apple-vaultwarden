#!/usr/bin/env bash
set -euo pipefail

# Disposable Vaultwarden live integration test runner.
# Supports Docker or Podman locally or on a remote SSH host via loopback tunnel.
#
# Usage:
#   ./Scripts/test-integration.sh                          # local Docker/Podman or OPENVAULT_INTEGRATION_URL
#   ./Scripts/test-integration.sh --ssh-host test-env      # disposable container on remote SSH host via loopback tunnel
#   ./Scripts/test-integration.sh --url http://127.0.0.1:18080

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

SSH_HOST=""
PORT="${OPENVAULT_INTEGRATION_PORT:-18080}"
URL_OVERRIDE="${OPENVAULT_INTEGRATION_URL:-}"
# Keep qualification runs reproducible. Override explicitly for a compatibility probe.
IMAGE="${OPENVAULT_VAULTWARDEN_IMAGE:-docker.io/vaultwarden/server:1.37.5}"
CONTAINER_NAME="openvault-vw-integration-$$"
LOCAL_RUNTIME=""
REMOTE_RUNTIME=""
STARTED_LOCAL=0
STARTED_REMOTE=0
TUNNEL_PID=""

require_arg() {
  if [[ $# -lt 2 ]]; then
    echo "Missing value for $1." >&2
    exit 2
  fi
}

sh_quote() {
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ssh-host) require_arg "$@"; SSH_HOST="$2"; shift 2 ;;
    --port) require_arg "$@"; PORT="$2"; shift 2 ;;
    --url) require_arg "$@"; URL_OVERRIDE="$2"; shift 2 ;;
    --image) require_arg "$@"; IMAGE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--ssh-host HOST] [--port PORT] [--url URL] [--image IMAGE]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
  echo "Invalid port '$PORT' (expected integer 1..65535)." >&2
  exit 2
fi

cleanup() {
  if [[ -n "$TUNNEL_PID" ]]; then
    kill "$TUNNEL_PID" >/dev/null 2>&1 || true
    wait "$TUNNEL_PID" >/dev/null 2>&1 || true
  fi
  if [[ "$STARTED_REMOTE" -eq 1 && -n "$SSH_HOST" && -n "$REMOTE_RUNTIME" ]]; then
    ssh -o BatchMode=yes -- "$SSH_HOST" \
      "sh -s -- $(sh_quote "$REMOTE_RUNTIME") $(sh_quote "$CONTAINER_NAME")" <<'EOF' || true
"$1" rm -f "$2" >/dev/null 2>&1 || true
EOF
  fi
  if [[ "$STARTED_LOCAL" -eq 1 && -n "$LOCAL_RUNTIME" ]]; then
    "$LOCAL_RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_alive() {
  local target_url="$1"
  for _ in $(seq 1 40); do
    if [[ -n "$TUNNEL_PID" ]] && ! kill -0 "$TUNNEL_PID" >/dev/null 2>&1; then
      echo "SSH tunnel exited unexpectedly before Vaultwarden became ready." >&2
      return 1
    fi
    if curl -fsS "${target_url}/alive" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "Timed out waiting for Vaultwarden at ${target_url}/alive" >&2
  return 1
}

if [[ -n "$URL_OVERRIDE" ]]; then
  export OPENVAULT_INTEGRATION_URL="$URL_OVERRIDE"
elif [[ -n "$SSH_HOST" ]]; then
  REMOTE_RUNTIME="$(ssh -o BatchMode=yes -- "$SSH_HOST" 'command -v docker || command -v podman || true')"
  if [[ -z "$REMOTE_RUNTIME" ]]; then
    echo "Neither docker nor podman found on $SSH_HOST." >&2
    exit 1
  fi
  echo "==> Starting disposable Vaultwarden container ($IMAGE) on $SSH_HOST via $(basename "$REMOTE_RUNTIME") (127.0.0.1:${PORT})..."
  ssh -o BatchMode=yes -- "$SSH_HOST" \
    "sh -s -- $(sh_quote "$REMOTE_RUNTIME") $(sh_quote "$CONTAINER_NAME") $(sh_quote "$PORT") $(sh_quote "$IMAGE")" <<'EOF'
set -eu
runtime=$1
name=$2
port=$3
image=$4
exec "$runtime" run -d --name "$name" \
  -p "127.0.0.1:${port}:80" \
  -e SIGNUPS_ALLOWED=true \
  -e SIGNUPS_VERIFY=false \
  -e I_REALLY_WANT_VOLATILE_STORAGE=true \
  -e WEBSOCKET_ENABLED=true \
  -e LOGIN_RATELIMIT_MAX_BURST=100 \
  -e "DOMAIN=http://127.0.0.1:${port}" \
  "$image" >/dev/null
EOF
  STARTED_REMOTE=1

  echo "==> Opening loopback SSH tunnel 127.0.0.1:${PORT} -> ${SSH_HOST}:127.0.0.1:${PORT}..."
  ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -N -L "127.0.0.1:${PORT}:127.0.0.1:${PORT}" -- "$SSH_HOST" &
  TUNNEL_PID=$!

  export OPENVAULT_INTEGRATION_URL="http://127.0.0.1:${PORT}"
  wait_for_alive "$OPENVAULT_INTEGRATION_URL"
else
  LOCAL_RUNTIME="$(command -v docker || command -v podman || true)"
  if [[ -z "$LOCAL_RUNTIME" ]]; then
    echo "No --url, --ssh-host, or local docker/podman available." >&2
    exit 1
  fi
  echo "==> Starting local disposable Vaultwarden container ($IMAGE) via $(basename "$LOCAL_RUNTIME") (127.0.0.1:${PORT})..."
  "$LOCAL_RUNTIME" run -d --name "$CONTAINER_NAME" \
    -p "127.0.0.1:${PORT}:80" \
    -e SIGNUPS_ALLOWED=true \
    -e SIGNUPS_VERIFY=false \
    -e I_REALLY_WANT_VOLATILE_STORAGE=true \
    -e WEBSOCKET_ENABLED=true \
    -e LOGIN_RATELIMIT_MAX_BURST=100 \
    -e DOMAIN="http://127.0.0.1:${PORT}" \
    "$IMAGE" >/dev/null
  STARTED_LOCAL=1
  export OPENVAULT_INTEGRATION_URL="http://127.0.0.1:${PORT}"
  wait_for_alive "$OPENVAULT_INTEGRATION_URL"
fi

# Record the binary version of our own disposable fixture. An overridden
# external endpoint is never inspected or printed by this runner.
if [[ "$STARTED_REMOTE" -eq 1 ]]; then
  ssh -o BatchMode=yes -- "$SSH_HOST" \
    "sh -s -- $(sh_quote "$REMOTE_RUNTIME") $(sh_quote "$CONTAINER_NAME")" <<'EOF'
exec "$1" exec "$2" /vaultwarden --version
EOF
elif [[ "$STARTED_LOCAL" -eq 1 ]]; then
  "$LOCAL_RUNTIME" exec "$CONTAINER_NAME" /vaultwarden --version
fi

echo "==> Running LiveVaultwardenIntegrationTests..."
swift test --package-path "$REPO_ROOT" --test-product VaultCoreTests --filter LiveVaultwardenIntegrationTests
