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

REPO_ROOT="$(git rev-parse --show-toplevel)"
LOCAL_SIGNING_CONFIG="$REPO_ROOT/.openvault.signing.local"
if [[ ! -f "$LOCAL_SIGNING_CONFIG" ]]; then
  COMMON_GIT_DIR="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  if [[ -n "$COMMON_GIT_DIR" ]]; then
    COMMON_ROOT="$(cd "$COMMON_GIT_DIR/.." 2>/dev/null && pwd || true)"
    if [[ -n "$COMMON_ROOT" && -f "$COMMON_ROOT/.openvault.signing.local" ]]; then
      LOCAL_SIGNING_CONFIG="$COMMON_ROOT/.openvault.signing.local"
    fi
  fi
fi
if [[ -f "$LOCAL_SIGNING_CONFIG" ]]; then
  while IFS='=' read -r raw_key raw_val; do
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
    --team) TEAM_ID="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --configuration) CONFIGURATION="$2"; shift 2 ;;
    --simulator) SIMULATOR=1; shift ;;
    --device) DEVICE_ID="$2"; shift 2 ;;
    --install) INSTALL=1; shift ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$PLATFORM" != "macos" && "$PLATFORM" != "ios" ]]; then
  echo "Unknown platform '$PLATFORM' (expected 'macos' or 'ios')." >&2
  exit 1
fi

NEEDS_SIGNING=1
if [[ "$PLATFORM" == "ios" && "$SIMULATOR" -eq 1 ]]; then
  NEEDS_SIGNING=0
fi

if [[ "$NEEDS_SIGNING" -eq 1 && -z "$TEAM_ID" ]]; then
  echo "Signed $PLATFORM build requires --team TEAM_ID, OPENVAULT_DEVELOPMENT_TEAM, or .openvault.signing.local." >&2
  exit 1
fi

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
OPENVAULT_DEVELOPMENT_TEAM="$TEAM_ID" OPENVAULT_BUNDLE_ID="$BUNDLE_ID" xcodegen generate --spec project.yml

DERIVED="$REPO_ROOT/build/DerivedData"
mkdir -p "$DERIVED"

if [[ "$PLATFORM" == "macos" ]]; then
  SCHEME="OpenVault"
  DEST="platform=macOS"
  APP_PATH="$DERIVED/Build/Products/${CONFIGURATION}/OpenVault.app"
  AUTOFILL_PATH="$APP_PATH/Contents/PlugIns/OpenVaultAutoFill.appex"
  APP_PROFILE="$MACOS_APP_PROFILE"
  AUTOFILL_PROFILE="$MACOS_AUTOFILL_PROFILE"
  APP_PROFILE_VAR="OPENVAULT_MACOS_APP_PROFILE"
  AUTOFILL_PROFILE_VAR="OPENVAULT_MACOS_AUTOFILL_PROFILE"
else
  SCHEME="OpenVault-iOS"
  if [[ "$SIMULATOR" -eq 1 ]]; then
    DEST="generic/platform=iOS Simulator"
    APP_PATH="$DERIVED/Build/Products/${CONFIGURATION}-iphonesimulator/OpenVault.app"
  else
    DEST="generic/platform=iOS"
    APP_PATH="$DERIVED/Build/Products/${CONFIGURATION}-iphoneos/OpenVault.app"
  fi
  AUTOFILL_PATH="$APP_PATH/PlugIns/OpenVaultAutoFill.appex"
  APP_PROFILE="$IOS_APP_PROFILE"
  AUTOFILL_PROFILE="$IOS_AUTOFILL_PROFILE"
  APP_PROFILE_VAR="OPENVAULT_IOS_APP_PROFILE"
  AUTOFILL_PROFILE_VAR="OPENVAULT_IOS_AUTOFILL_PROFILE"
fi

BUILD_ARGS=(
  -project "$REPO_ROOT/OpenVault.xcodeproj"
  -scheme "$SCHEME"
  -configuration "$CONFIGURATION"
  -destination "$DEST"
  -derivedDataPath "$DERIVED"
  -skipMacroValidation
  "OPENVAULT_BUNDLE_ID=$BUNDLE_ID"
)

if [[ "$NEEDS_SIGNING" -eq 1 ]]; then
  BUILD_ARGS+=("DEVELOPMENT_TEAM=$TEAM_ID")
  if [[ -n "$SIGN_IDENTITY" || -n "$APP_PROFILE" || -n "$AUTOFILL_PROFILE" ]]; then
    BUILD_ARGS+=(
      "CODE_SIGN_STYLE=Manual"
      "CODE_SIGN_IDENTITY=${SIGN_IDENTITY:-Apple Development}"
    )
    if [[ -n "$APP_PROFILE" ]]; then
      BUILD_ARGS+=("${APP_PROFILE_VAR}=${APP_PROFILE}")
    fi
    if [[ -n "$AUTOFILL_PROFILE" ]]; then
      BUILD_ARGS+=("${AUTOFILL_PROFILE_VAR}=${AUTOFILL_PROFILE}")
    fi
  else
    BUILD_ARGS+=(-allowProvisioningUpdates)
  fi
else
  BUILD_ARGS+=(CODE_SIGNING_ALLOWED=NO)
fi

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Versions/Current/Frameworks/LaunchServices.framework/Versions/Current/Support/lsregister"
mkdir -p "$REPO_ROOT/build"
touch "$REPO_ROOT/build/.metadata_never_index"

# Remove stale .app/.appex bundles from previous build configurations so Spotlight/LaunchServices
# never accumulate duplicates and Xcode always freshly signs embedded extensions.
if [[ -d "$DERIVED/Build/Products" ]]; then
  while IFS= read -r stale_bundle; do
    [[ -n "$stale_bundle" ]] || continue
    "$LSREGISTER" -u "$stale_bundle" >/dev/null 2>&1 || true
    rm -rf "$stale_bundle"
  done < <(find "$DERIVED/Build/Products" -maxdepth 2 \( -name "*.app" -o -name "*.appex" \) 2>/dev/null)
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
    rm -rf "$DEST_APP"
    ditto "$APP_PATH" "$DEST_APP"
    codesign --verify --deep --strict "$DEST_APP"
    "$LSREGISTER" -u "$APP_PATH" >/dev/null 2>&1 || true
    rm -rf "$APP_PATH"
    "$LSREGISTER" -f -R "$DEST_APP" >/dev/null 2>&1 || true
    pluginkit -a "$DEST_APP/Contents/PlugIns/OpenVaultAutoFill.appex" >/dev/null 2>&1 || true
    echo "==> Installed: $DEST_APP"
  else
    if [[ "$SIMULATOR" -eq 1 ]]; then
      echo "--install is only supported for physical iOS devices (omit --simulator)." >&2
      exit 1
    fi
    if [[ -z "$DEVICE_ID" ]]; then
      JSON_FILE="$(mktemp)"
      trap 'rm -f "$JSON_FILE"' EXIT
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
      if [[ -z "$DEVICE_ID" ]]; then
        echo "Could not auto-detect a single paired physical iOS device. Re-run with --device <UDID>." >&2
        exit 1
      fi
    fi
    echo "==> Installing onto iOS device $DEVICE_ID..."
    xcrun devicectl device install app --device "$DEVICE_ID" "$APP_PATH"
    "$LSREGISTER" -u "$APP_PATH" >/dev/null 2>&1 || true
    rm -rf "$APP_PATH"
    echo "==> Installed onto $DEVICE_ID."
  fi
elif [[ "$SIMULATOR" -eq 1 ]]; then
  "$LSREGISTER" -u "$APP_PATH" >/dev/null 2>&1 || true
  rm -rf "$APP_PATH"
fi
