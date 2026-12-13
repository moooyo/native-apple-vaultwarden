#!/usr/bin/env bash
set -euo pipefail

# Renders SMAppService LaunchAgent plist templates into OpenVault.app/Contents/Library/LaunchAgents/.
# Runs pre-codesign during the OpenVault macOS target build under ENABLE_USER_SCRIPT_SANDBOXING=YES.

SRCROOT="${SRCROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DEVELOPMENT_TEAM="${DEVELOPMENT_TEAM:-}"
OPENVAULT_BUNDLE_ID="${OPENVAULT_BUNDLE_ID:-}"
TARGET_BUILD_DIR="${TARGET_BUILD_DIR:-}"
CONTENTS_FOLDER_PATH="${CONTENTS_FOLDER_PATH:-}"

if [[ -z "$DEVELOPMENT_TEAM" ]]; then
  echo "error: render-launchagents.sh requires non-empty DEVELOPMENT_TEAM." >&2
  exit 1
fi

if [[ ! "$DEVELOPMENT_TEAM" =~ ^[A-Za-z0-9]{10}$ ]]; then
  echo "error: render-launchagents.sh received invalid DEVELOPMENT_TEAM '$DEVELOPMENT_TEAM'." >&2
  exit 1
fi

if [[ -z "$OPENVAULT_BUNDLE_ID" ]]; then
  echo "error: render-launchagents.sh requires non-empty OPENVAULT_BUNDLE_ID." >&2
  exit 1
fi

if [[ "$OPENVAULT_BUNDLE_ID" == *'$('* || "$OPENVAULT_BUNDLE_ID" == *'${'* || "$OPENVAULT_BUNDLE_ID" == *'__'* || "$OPENVAULT_BUNDLE_ID" =~ [[:space:]\"\'\\] ]]; then
  echo "error: render-launchagents.sh received invalid OPENVAULT_BUNDLE_ID '$OPENVAULT_BUNDLE_ID'." >&2
  exit 1
fi

if [[ -z "$TARGET_BUILD_DIR" || -z "$CONTENTS_FOLDER_PATH" ]]; then
  echo "error: render-launchagents.sh requires TARGET_BUILD_DIR and CONTENTS_FOLDER_PATH." >&2
  exit 1
fi

DEST_DIR="${TARGET_BUILD_DIR}/${CONTENTS_FOLDER_PATH}/Library/LaunchAgents"
mkdir -p "$DEST_DIR"

render_template() {
  local template_path="$1"
  local output_path="$2"

  if [[ ! -f "$template_path" ]]; then
    echo "error: LaunchAgent template not found: $template_path" >&2
    exit 1
  fi

  local content
  content="$(<"$template_path")"
  content="${content//__DEVELOPMENT_TEAM__/$DEVELOPMENT_TEAM}"
  content="${content//__OPENVAULT_BUNDLE_ID__/$OPENVAULT_BUNDLE_ID}"

  printf '%s\n' "$content" > "$output_path"

  if grep -Eq '(__[A-Z0-9_]+__|\$\(|\$\{)' "$output_path"; then
    echo "error: Unexpanded template placeholder remains in $output_path" >&2
    exit 1
  fi

  /usr/bin/plutil -lint "$output_path" >/dev/null
}

render_template \
  "${SRCROOT}/App/macOS/CoreService/dev.moooyo.openvault.core.plist.in" \
  "${DEST_DIR}/${OPENVAULT_BUNDLE_ID}.core.plist"

render_template \
  "${SRCROOT}/App/macOS/SSHBridge/dev.moooyo.openvault.ssh-bridge.plist.in" \
  "${DEST_DIR}/${OPENVAULT_BUNDLE_ID}.ssh-bridge.plist"
