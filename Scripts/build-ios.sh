#!/usr/bin/env bash
set -euo pipefail

# OpenVault iOS / iPadOS dual-profile build & device-install script.
#
# Usage:
#   ./Scripts/build-ios.sh --profile signed [--team TEAM_ID] [--bundle-id ID] [--destination device|simulator] [--device UDID] [--install] [--skip-tests]
#   ./Scripts/build-ios.sh --profile local --destination simulator [--skip-tests]
#
# Optional local defaults (gitignored): .openvault.signing.local at repository root
#   OPENVAULT_DEVELOPMENT_TEAM=YOUR_TEAM_ID
#   OPENVAULT_BUNDLE_ID=dev.moooyo.openvault
#   OPENVAULT_SIGN_IDENTITY=...
#   OPENVAULT_IOS_APP_PROFILE=OpenVault iOS Dev
#   OPENVAULT_IOS_AUTOFILL_PROFILE=OpenVault AutoFill iOS Dev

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
      OPENVAULT_IOS_APP_PROFILE) : "${OPENVAULT_IOS_APP_PROFILE:=$val}" ;;
      OPENVAULT_IOS_AUTOFILL_PROFILE) : "${OPENVAULT_IOS_AUTOFILL_PROFILE:=$val}" ;;
    esac
  done < "$LOCAL_SIGNING_CONFIG"
fi

PROFILE="signed"
DESTINATION=""
CONFIGURATION="Release"
TEAM_ID="${OPENVAULT_DEVELOPMENT_TEAM:-}"
BUNDLE_ID="${OPENVAULT_BUNDLE_ID:-dev.moooyo.openvault}"
SIGN_IDENTITY="${OPENVAULT_SIGN_IDENTITY:-}"
IOS_APP_PROFILE="${OPENVAULT_IOS_APP_PROFILE:-}"
IOS_AUTOFILL_PROFILE="${OPENVAULT_IOS_AUTOFILL_PROFILE:-}"
ALLOW_PROVISIONING_UPDATES=1
DEVICE_ID=""
INSTALL_TO_DEVICE=0
OUTPUT_DIR="build/ios"
SKIP_TESTS=0

usage() {
  cat <<'EOF'
Usage: build-ios.sh [options]
  --profile signed|local        Build profile (default: signed)
  --destination device|simulator Build target (default: device for signed, simulator for local)
  --configuration Debug|Release Build configuration (default: Release)
  --team TEAM_ID                (signed) Apple Developer Team ID (or OPENVAULT_DEVELOPMENT_TEAM / .openvault.signing.local)
  --bundle-id ID                (signed) Base Bundle ID prefix (default: dev.moooyo.openvault)
  --sign-identity ID            (signed) Explicit signing identity override (switches to Manual signing)
  --app-profile NAME            (signed) Manual provisioning profile name/UUID for OpenVault-iOS
  --autofill-profile NAME       (signed) Manual provisioning profile name/UUID for OpenVaultAutoFill-iOS
  --no-provisioning-updates     (signed) Disable xcodebuild -allowProvisioningUpdates
  --device UDID_OR_NAME         Physical iOS device identifier for --install (auto-detects single connected device if omitted)
  --install                     Install built OpenVault.app onto a connected iOS device via xcrun devicectl
  --output-dir DIR              Destination directory for verified app bundle copy (default: build/ios)
  --skip-tests                  Skip pre-build swift test gate
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --destination) DESTINATION="$2"; shift 2 ;;
    --configuration) CONFIGURATION="$2"; shift 2 ;;
    --team) TEAM_ID="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --app-profile) IOS_APP_PROFILE="$2"; shift 2 ;;
    --autofill-profile) IOS_AUTOFILL_PROFILE="$2"; shift 2 ;;
    --no-provisioning-updates) ALLOW_PROVISIONING_UPDATES=0; shift ;;
    --device) DEVICE_ID="$2"; shift 2 ;;
    --install) INSTALL_TO_DEVICE=1; shift ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$PROFILE" != "local" && "$PROFILE" != "signed" ]]; then
  echo "Invalid --profile '$PROFILE' (expected 'local' or 'signed')." >&2
  exit 1
fi

if [[ -z "$DESTINATION" ]]; then
  if [[ "$PROFILE" == "signed" ]]; then
    DESTINATION="device"
  else
    DESTINATION="simulator"
  fi
fi

if [[ "$DESTINATION" != "device" && "$DESTINATION" != "simulator" ]]; then
  echo "Invalid --destination '$DESTINATION' (expected 'device' or 'simulator')." >&2
  exit 1
fi

if [[ "$PROFILE" == "local" && "$DESTINATION" == "device" ]]; then
  echo "--destination device requires --profile signed." >&2
  exit 1
fi

if [[ "$INSTALL_TO_DEVICE" -eq 1 && "$DESTINATION" != "device" ]]; then
  echo "--install requires --destination device." >&2
  exit 1
fi

if [[ "$PROFILE" == "signed" && -z "$TEAM_ID" ]]; then
  echo "--profile signed requires --team TEAM_ID, OPENVAULT_DEVELOPMENT_TEAM, or .openvault.signing.local." >&2
  exit 1
fi

HAS_MANUAL_PROFILES=0
if [[ -n "$IOS_APP_PROFILE" || -n "$IOS_AUTOFILL_PROFILE" ]]; then
  HAS_MANUAL_PROFILES=1
  if [[ "$PROFILE" == "signed" && "$DESTINATION" == "device" ]] && [[ -z "$IOS_APP_PROFILE" || -z "$IOS_AUTOFILL_PROFILE" ]]; then
    echo "Manual iOS signing requires both OPENVAULT_IOS_APP_PROFILE and OPENVAULT_IOS_AUTOFILL_PROFILE." >&2
    exit 1
  fi
fi

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE

cd "$REPO_ROOT"

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "Refusing to build from a dirty working tree. Commit or stash tracked changes first." >&2
  exit 1
fi

command -v xcodegen >/dev/null 2>&1 || { echo "xcodegen not found on PATH" >&2; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { echo "xcodebuild not found" >&2; exit 1; }

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "==> Running SwiftPM test gate..."
  swift test
fi

SHORT_SHA="$(git rev-parse --short=8 HEAD)"
WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$OUTPUT_DIR"
OUTPUT_ABS="$(cd "$OUTPUT_DIR" && pwd)"

echo "==> Exporting clean HEAD ($SHORT_SHA) via git archive..."
SRC_DIR="$WORK_DIR/src"
mkdir -p "$SRC_DIR"
GIT_ATTR_NOSYSTEM=1 git --no-replace-objects archive HEAD | tar -x -C "$SRC_DIR"

SPEC_FILE="Config/profile.${PROFILE}.yml"
echo "==> Generating Xcode project from $SPEC_FILE..."
(
  cd "$SRC_DIR"
  OPENVAULT_DEVELOPMENT_TEAM="$TEAM_ID" OPENVAULT_BUNDLE_ID="$BUNDLE_ID" \
    xcodegen generate --spec "$SPEC_FILE" --project .
  mkdir -p OpenVault.xcodeproj/project.xcworkspace/xcshareddata/swiftpm
  cp "$REPO_ROOT/Package.resolved" OpenVault.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved
)

DERIVED="$WORK_DIR/derived"
if [[ "$DESTINATION" == "device" ]]; then
  XCODE_DEST="generic/platform=iOS"
  PRODUCTS_SUBDIR="${CONFIGURATION}-iphoneos"
else
  XCODE_DEST="generic/platform=iOS Simulator"
  PRODUCTS_SUBDIR="${CONFIGURATION}-iphonesimulator"
fi

BUILD_ARGS=(
  -project "$SRC_DIR/OpenVault.xcodeproj"
  -scheme OpenVault-iOS
  -configuration "$CONFIGURATION"
  -destination "$XCODE_DEST"
  -derivedDataPath "$DERIVED"
  -onlyUsePackageVersionsFromResolvedFile
)

if [[ "$PROFILE" == "signed" ]]; then
  BUILD_ARGS+=("DEVELOPMENT_TEAM=$TEAM_ID" "OPENVAULT_BUNDLE_ID=$BUNDLE_ID")
  if [[ "$DESTINATION" == "device" && ( -n "$SIGN_IDENTITY" || "$HAS_MANUAL_PROFILES" -eq 1 ) ]]; then
    BUILD_ARGS+=("CODE_SIGN_STYLE=Manual")
    if [[ -n "$SIGN_IDENTITY" ]]; then
      BUILD_ARGS+=("CODE_SIGN_IDENTITY=$SIGN_IDENTITY")
    else
      BUILD_ARGS+=("CODE_SIGN_IDENTITY=Apple Development")
    fi
    if [[ "$HAS_MANUAL_PROFILES" -eq 1 ]]; then
      BUILD_ARGS+=(
        "OPENVAULT_IOS_APP_PROFILE=$IOS_APP_PROFILE"
        "OPENVAULT_IOS_AUTOFILL_PROFILE=$IOS_AUTOFILL_PROFILE"
      )
    fi
  elif [[ "$ALLOW_PROVISIONING_UPDATES" -eq 1 ]]; then
    BUILD_ARGS+=(-allowProvisioningUpdates)
  fi
fi

echo "==> Building OpenVault-iOS ($PROFILE profile, destination=$DESTINATION, config=$CONFIGURATION)..."
xcodebuild "${BUILD_ARGS[@]}" build

APP_PATH="$DERIVED/Build/Products/${PRODUCTS_SUBDIR}/OpenVault.app"
AUTOFILL_PATH="$APP_PATH/PlugIns/OpenVaultAutoFill.appex"
test -d "$APP_PATH" || { echo "Missing built iOS app at $APP_PATH" >&2; exit 1; }
test -d "$AUTOFILL_PATH" || { echo "Missing embedded iOS AutoFill extension at $AUTOFILL_PATH" >&2; exit 1; }

if [[ "$DESTINATION" == "device" ]]; then
  echo "==> Verifying iOS device bundle signatures..."
  codesign --verify --deep --strict --verbose=2 "$APP_PATH"
  codesign --verify --deep --strict --verbose=2 "$AUTOFILL_PATH"
fi

OUT_APP="$OUTPUT_ABS/OpenVault-iOS-${PROFILE}-${DESTINATION}-${SHORT_SHA}.app"
rm -rf "$OUT_APP"
ditto "$APP_PATH" "$OUT_APP"
echo "==> Exported iOS app bundle: $OUT_APP"

if [[ "$INSTALL_TO_DEVICE" -eq 1 ]]; then
  if [[ -z "$DEVICE_ID" ]]; then
    JSON_FILE="$WORK_DIR/devices.json"
    xcrun devicectl list devices --json-output "$JSON_FILE" >/dev/null
    DEVICE_ID="$(python3 -I - "$JSON_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
devices = []
for dev in data.get("result", {}).get("devices", []):
    hw = dev.get("hardwareProperties", {})
    conn = dev.get("connectionProperties", {})
    if hw.get("platform") == "iOS" and conn.get("tunnelState") in ("connected", "available", "paired"):
        ident = dev.get("identifier")
        if ident:
            devices.append(ident)
if len(devices) == 1:
    print(devices[0])
PY
)"
    if [[ -z "$DEVICE_ID" ]]; then
      echo "Could not auto-detect a single connected iOS device. Re-run with --device <UDID> (see 'xcrun devicectl list devices')." >&2
      exit 1
    fi
  fi

  echo "==> Installing $OUT_APP onto device $DEVICE_ID..."
  xcrun devicectl device install app --device "$DEVICE_ID" "$OUT_APP"
  echo "==> Installed successfully onto device $DEVICE_ID."
fi
