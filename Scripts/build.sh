#!/usr/bin/env bash
set -euo pipefail

# Unified cached build & install script for OpenVault (macOS & iOS/iPadOS).
#
# Usage:
#   ./Scripts/build.sh macos [--install] [--install-dir /Applications] [--configuration Release|Debug] [--skip-tests]
#   ./Scripts/build.sh ios   [--install] [--device UDID] [--simulator] [--configuration Release|Debug] [--skip-tests]
#
# Optional local defaults (gitignored): .openvault.signing.local at repository root
#   OPENVAULT_DEVELOPMENT_TEAM=YOUR_TEAM_ID
#   OPENVAULT_BUNDLE_ID=dev.moooyo.openvault
#   OPENVAULT_SIGN_IDENTITY=...
#   OPENVAULT_MACOS_APP_PROFILE=...
#   OPENVAULT_MACOS_AUTOFILL_PROFILE=...
#   OPENVAULT_IOS_APP_PROFILE=...
#   OPENVAULT_IOS_AUTOFILL_PROFILE=...

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Versions/Current/Frameworks/LaunchServices.framework/Versions/Current/Support/lsregister"
LOCAL_SIGNING_CONFIG="$REPO_ROOT/.openvault.signing.local"
if [[ ! -f "$LOCAL_SIGNING_CONFIG" ]]; then
  COMMON_GIT_DIR="$(git -C "$REPO_ROOT" rev-parse --git-common-dir 2>/dev/null || true)"
  if [[ -n "$COMMON_GIT_DIR" ]]; then
    if [[ "$COMMON_GIT_DIR" != /* ]]; then
      COMMON_GIT_DIR="$REPO_ROOT/$COMMON_GIT_DIR"
    fi
    COMMON_ROOT="$(cd "$COMMON_GIT_DIR/.." 2>/dev/null && pwd || true)"
    if [[ -n "$COMMON_ROOT" && -f "$COMMON_ROOT/.openvault.signing.local" ]]; then
      LOCAL_SIGNING_CONFIG="$COMMON_ROOT/.openvault.signing.local"
    fi
  fi
fi
if [[ -f "$LOCAL_SIGNING_CONFIG" ]]; then
  while IFS='=' read -r raw_key raw_val || [[ -n "$raw_key" ]]; do
    key="$(printf '%s' "$raw_key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -z "$key" || "$key" == \#* ]] && continue
    val="$(printf '%s' "$raw_val" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^"//;s/"$//;s/^'\''//;s/'\''$//')"
    case "$key" in
      OPENVAULT_DEVELOPMENT_TEAM) : "${OPENVAULT_DEVELOPMENT_TEAM:=$val}" ;;
      OPENVAULT_BUNDLE_ID) : "${OPENVAULT_BUNDLE_ID:=$val}" ;;
      OPENVAULT_SIGN_IDENTITY) : "${OPENVAULT_SIGN_IDENTITY:=$val}" ;;
      OPENVAULT_MACOS_APP_PROFILE) : "${OPENVAULT_MACOS_APP_PROFILE:=$val}" ;;
      OPENVAULT_MACOS_AUTOFILL_PROFILE) : "${OPENVAULT_MACOS_AUTOFILL_PROFILE:=$val}" ;;
      OPENVAULT_IOS_APP_PROFILE) : "${OPENVAULT_IOS_APP_PROFILE:=$val}" ;;
      OPENVAULT_IOS_AUTOFILL_PROFILE) : "${OPENVAULT_IOS_AUTOFILL_PROFILE:=$val}" ;;
    esac
  done < "$LOCAL_SIGNING_CONFIG"
fi

usage() {
  cat <<'EOF'
Usage: build.sh <macos|ios> [options]
  --team TEAM_ID           Apple Developer Team ID (or OPENVAULT_DEVELOPMENT_TEAM / .openvault.signing.local)
  --bundle-id ID           Base Bundle ID prefix (default: dev.moooyo.openvault)
  --sign-identity ID       Explicit signing identity (switches to Manual signing)
  --configuration CFG      Release or Debug (default: Release)
  --simulator              Build iOS for Simulator instead of physical device (ios only)
  --device UDID            Physical iOS device UDID for --install (auto-detects single paired device if omitted)
  --install                Install built app (/Applications on macOS, connected device on iOS)
  --install-dir DIR        macOS install directory (default: /Applications)
  --skip-tests             Skip pre-build swift test gate
EOF
}

require_arg() {
  if [[ $# -lt 2 ]]; then
    echo "Missing value for $1." >&2
    usage >&2
    exit 1
  fi
}

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  usage
  exit 0
fi

PLATFORM="$1"
shift

TEAM_ID="${OPENVAULT_DEVELOPMENT_TEAM:-}"
BUNDLE_ID="${OPENVAULT_BUNDLE_ID:-dev.moooyo.openvault}"
SIGN_IDENTITY="${OPENVAULT_SIGN_IDENTITY:-}"
MACOS_APP_PROFILE="${OPENVAULT_MACOS_APP_PROFILE:-}"
MACOS_AUTOFILL_PROFILE="${OPENVAULT_MACOS_AUTOFILL_PROFILE:-}"
IOS_APP_PROFILE="${OPENVAULT_IOS_APP_PROFILE:-}"
IOS_AUTOFILL_PROFILE="${OPENVAULT_IOS_AUTOFILL_PROFILE:-}"
CONFIGURATION="Release"
SIMULATOR=0
DEVICE_ID=""
INSTALL=0
INSTALL_DIR="/Applications"
SKIP_TESTS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --team) require_arg "$@"; TEAM_ID="$2"; shift 2 ;;
    --bundle-id) require_arg "$@"; BUNDLE_ID="$2"; shift 2 ;;
    --sign-identity) require_arg "$@"; SIGN_IDENTITY="$2"; shift 2 ;;
    --configuration) require_arg "$@"; CONFIGURATION="$2"; shift 2 ;;
    --simulator) SIMULATOR=1; shift ;;
    --device) require_arg "$@"; DEVICE_ID="$2"; shift 2 ;;
    --install) INSTALL=1; shift ;;
    --install-dir) require_arg "$@"; INSTALL_DIR="$2"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "$PLATFORM" != "macos" && "$PLATFORM" != "ios" ]]; then
  echo "Unknown platform '$PLATFORM' (expected 'macos' or 'ios')." >&2
  exit 1
fi

if [[ "$CONFIGURATION" != "Debug" && "$CONFIGURATION" != "Release" ]]; then
  echo "Unknown configuration '$CONFIGURATION' (expected 'Debug' or 'Release')." >&2
  exit 1
fi

if [[ "$PLATFORM" == "macos" && "$SIMULATOR" -eq 1 ]]; then
  echo "--simulator is only supported for ios builds." >&2
  exit 1
fi

if [[ "$PLATFORM" == "ios" && "$SIMULATOR" -eq 1 && "$INSTALL" -eq 1 ]]; then
  echo "--install is only supported for physical iOS devices (omit --simulator)." >&2
  exit 1
fi

DERIVED="$REPO_ROOT/build/DerivedData"
if [[ "$PLATFORM" == "macos" ]]; then
  SCHEME="OpenVault"
  DEST="platform=macOS"
  PRODUCTS_DIR="$DERIVED/Build/Products/${CONFIGURATION}"
  APP_PATH="$PRODUCTS_DIR/OpenVault.app"
  AUTOFILL_PATH="$APP_PATH/Contents/PlugIns/OpenVaultAutoFill.appex"
  APP_PROFILE="$MACOS_APP_PROFILE"
  AUTOFILL_PROFILE="$MACOS_AUTOFILL_PROFILE"
  APP_PROFILE_VAR="OPENVAULT_MACOS_APP_PROFILE"
  AUTOFILL_PROFILE_VAR="OPENVAULT_MACOS_AUTOFILL_PROFILE"
else
  SCHEME="OpenVault-iOS"
  if [[ "$SIMULATOR" -eq 1 ]]; then
    DEST="generic/platform=iOS Simulator"
    PRODUCTS_DIR="$DERIVED/Build/Products/${CONFIGURATION}-iphonesimulator"
  else
    DEST="generic/platform=iOS"
    PRODUCTS_DIR="$DERIVED/Build/Products/${CONFIGURATION}-iphoneos"
  fi
  APP_PATH="$PRODUCTS_DIR/OpenVault.app"
  AUTOFILL_PATH="$APP_PATH/PlugIns/OpenVaultAutoFill.appex"
  APP_PROFILE="$IOS_APP_PROFILE"
  AUTOFILL_PROFILE="$IOS_AUTOFILL_PROFILE"
  APP_PROFILE_VAR="OPENVAULT_IOS_APP_PROFILE"
  AUTOFILL_PROFILE_VAR="OPENVAULT_IOS_AUTOFILL_PROFILE"
fi
STANDALONE_AUTOFILL_PATH="$PRODUCTS_DIR/OpenVaultAutoFill.appex"

NEEDS_SIGNING=1
if [[ "$PLATFORM" == "ios" && "$SIMULATOR" -eq 1 ]]; then
  NEEDS_SIGNING=0
fi

if [[ "$NEEDS_SIGNING" -eq 1 && -z "$TEAM_ID" ]]; then
  echo "Signed $PLATFORM build requires --team TEAM_ID, OPENVAULT_DEVELOPMENT_TEAM, or .openvault.signing.local." >&2
  exit 1
fi

MANUAL_SIGNING=0
if [[ "$NEEDS_SIGNING" -eq 1 && ( -n "$SIGN_IDENTITY" || -n "$APP_PROFILE" || -n "$AUTOFILL_PROFILE" ) ]]; then
  MANUAL_SIGNING=1
  if [[ -z "$APP_PROFILE" || -z "$AUTOFILL_PROFILE" ]]; then
    echo "Manual signing for $PLATFORM requires both $APP_PROFILE_VAR and $AUTOFILL_PROFILE_VAR." >&2
    exit 1
  fi
fi

JSON_FILE=""
STAGING_DIR=""
cleanup() {
  if [[ -n "$JSON_FILE" ]]; then
    rm -f "$JSON_FILE"
  fi
  if [[ -n "$STAGING_DIR" && -d "$STAGING_DIR" ]]; then
    if [[ -d "$STAGING_DIR/OpenVault.app" ]]; then
      "$LSREGISTER" -u "$STAGING_DIR/OpenVault.app" >/dev/null 2>&1 || true
    fi
    rm -rf "$STAGING_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

remove_built_bundles() {
  local bundle
  for bundle in "$APP_PATH" "$STANDALONE_AUTOFILL_PATH"; do
    if [[ -e "$bundle" ]]; then
      "$LSREGISTER" -u "$bundle" >/dev/null 2>&1 || true
      rm -rf "$bundle"
    fi
  done
}

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE

cd "$REPO_ROOT"
command -v xcodegen >/dev/null 2>&1 || { echo "xcodegen not found on PATH" >&2; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { echo "xcodebuild not found" >&2; exit 1; }

echo "==> Verifying security boundaries..."
./Scripts/verify-security-boundaries.sh

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "==> Running SwiftPM test suite..."
  swift test
fi

echo "==> Regenerating Xcode project..."
xcodegen generate --use-cache --spec project.yml

mkdir -p "$DERIVED"

BUILD_ARGS=(
  -project "$REPO_ROOT/OpenVault.xcodeproj"
  -scheme "$SCHEME"
  -configuration "$CONFIGURATION"
  -destination "$DEST"
  -derivedDataPath "$DERIVED"
  "OPENVAULT_BUNDLE_ID=$BUNDLE_ID"
)

if [[ "$NEEDS_SIGNING" -eq 1 ]]; then
  BUILD_ARGS+=("DEVELOPMENT_TEAM=$TEAM_ID")
  if [[ "$MANUAL_SIGNING" -eq 1 ]]; then
    BUILD_ARGS+=(
      "CODE_SIGN_STYLE=Manual"
      "CODE_SIGN_IDENTITY=${SIGN_IDENTITY:-Apple Development}"
      "${APP_PROFILE_VAR}=${APP_PROFILE}"
      "${AUTOFILL_PROFILE_VAR}=${AUTOFILL_PROFILE}"
    )
  else
    BUILD_ARGS+=(-allowProvisioningUpdates)
  fi
else
  BUILD_ARGS+=(CODE_SIGNING_ALLOWED=NO)
fi

mkdir -p "$REPO_ROOT/build"
touch "$REPO_ROOT/build/.metadata_never_index"

# Remove stale .app/.appex bundles in the active configuration/platform product directory so
# Spotlight/LaunchServices never accumulate duplicates and Xcode freshly signs embedded extensions.
if [[ -d "$PRODUCTS_DIR" ]]; then
  while IFS= read -r stale_bundle; do
    [[ -n "$stale_bundle" ]] || continue
    "$LSREGISTER" -u "$stale_bundle" >/dev/null 2>&1 || true
    rm -rf "$stale_bundle"
  done < <(find "$PRODUCTS_DIR" -maxdepth 1 \( -name "*.app" -o -name "*.appex" \) 2>/dev/null)
fi

echo "==> Building $SCHEME ($CONFIGURATION, $DEST)..."
xcodebuild "${BUILD_ARGS[@]}" build

test -d "$APP_PATH" || { echo "Missing built app at $APP_PATH" >&2; exit 1; }
test -d "$AUTOFILL_PATH" || { echo "Missing embedded AutoFill extension at $AUTOFILL_PATH" >&2; exit 1; }

if [[ "$NEEDS_SIGNING" -eq 1 ]]; then
  echo "==> Verifying bundle signatures..."
  codesign --verify --deep --strict "$APP_PATH"
  codesign --verify --deep --strict "$AUTOFILL_PATH"
  if [[ "$PLATFORM" == "macos" ]]; then
    ./Scripts/verify-security-boundaries.sh --app "$APP_PATH"
  fi
fi

echo "==> Built: $APP_PATH"

if [[ "$INSTALL" -eq 1 ]]; then
  if [[ "$PLATFORM" == "macos" ]]; then
    mkdir -p "$INSTALL_DIR"
    DEST_APP="$INSTALL_DIR/OpenVault.app"
    echo "==> Installing to $DEST_APP..."
    STAGING_DIR="$(mktemp -d "$INSTALL_DIR/.OpenVault.staging.XXXXXX")"
    STAGING_APP="$STAGING_DIR/OpenVault.app"
    ditto "$APP_PATH" "$STAGING_APP"
    codesign --verify --deep --strict "$STAGING_APP"
    if [[ -e "$DEST_APP" ]]; then
      BACKUP_APP="$STAGING_DIR/OpenVault.app.backup"
      mv "$DEST_APP" "$BACKUP_APP"
      if ! mv "$STAGING_APP" "$DEST_APP"; then
        mv "$BACKUP_APP" "$DEST_APP" || true
        exit 1
      fi
    else
      mv "$STAGING_APP" "$DEST_APP"
    fi
    rm -rf "$STAGING_DIR"
    STAGING_DIR=""
    remove_built_bundles
    "$LSREGISTER" -f -R "$DEST_APP" >/dev/null 2>&1 || true
    pluginkit -a "$DEST_APP/Contents/PlugIns/OpenVaultAutoFill.appex" >/dev/null 2>&1 || true
    echo "==> Installed: $DEST_APP"
  else
    if [[ -z "$DEVICE_ID" ]]; then
      JSON_FILE="$(mktemp)"
      xcrun devicectl list devices --json-output "$JSON_FILE" >/dev/null
      DEVICE_ID="$(python3 -I - "$JSON_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
active, paired = [], []
for dev in data.get("result", {}).get("devices", []):
    hw = dev.get("hardwareProperties", {})
    conn = dev.get("connectionProperties", {})
    if hw.get("platform") != "iOS" or hw.get("reality") != "physical":
        continue
    if conn.get("pairingState") != "paired":
        continue
    ident = hw.get("udid") or dev.get("identifier")
    if not ident:
        continue
    paired.append(ident)
    if conn.get("tunnelState") in ("connected", "available"):
        active.append(ident)
if len(active) == 1:
    print(active[0])
elif len(paired) == 1:
    print(paired[0])
PY
)"
      rm -f "$JSON_FILE"
      JSON_FILE=""
      if [[ -z "$DEVICE_ID" ]]; then
        echo "Could not auto-detect a single paired physical iOS device. Re-run with --device <UDID>." >&2
        exit 1
      fi
    fi
    echo "==> Installing onto iOS device $DEVICE_ID..."
    xcrun devicectl device install app --device "$DEVICE_ID" "$APP_PATH"
    remove_built_bundles
    echo "==> Installed onto $DEVICE_ID."
  fi
elif [[ "$SIMULATOR" -eq 1 ]]; then
  remove_built_bundles
fi
