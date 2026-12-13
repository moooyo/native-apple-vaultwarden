#!/usr/bin/env bash
set -euo pipefail

# OpenVault macOS dual-profile build & export script.
#
# Usage:
#   ./Scripts/export-macos.sh --profile local [--self-signed] [--signing-dir DIR] [--output-dir DIR] [--skip-tests]
#   ./Scripts/export-macos.sh --profile signed [--team TEAM_ID] [--bundle-id ID] [--sign-identity ID] [--notarize-profile PROFILE] [--install] [--output-dir DIR] [--skip-tests]
#
# Optional local defaults (gitignored): .openvault.signing.local at repository root
#   OPENVAULT_DEVELOPMENT_TEAM=YOUR_TEAM_ID
#   OPENVAULT_BUNDLE_ID=dev.moooyo.openvault
#   OPENVAULT_SIGN_IDENTITY=...
#   OPENVAULT_NOTARIZE_PROFILE=...
#   OPENVAULT_MACOS_APP_PROFILE=OpenVault macOS Dev
#   OPENVAULT_MACOS_AUTOFILL_PROFILE=OpenVault AutoFill macOS Dev
#   OPENVAULT_MACOS_CORE_PROFILE=OpenVault Core macOS Dev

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
      OPENVAULT_NOTARIZE_PROFILE) : "${OPENVAULT_NOTARIZE_PROFILE:=$val}" ;;
      OPENVAULT_MACOS_APP_PROFILE) : "${OPENVAULT_MACOS_APP_PROFILE:=$val}" ;;
      OPENVAULT_MACOS_AUTOFILL_PROFILE) : "${OPENVAULT_MACOS_AUTOFILL_PROFILE:=$val}" ;;
      OPENVAULT_MACOS_CORE_PROFILE) : "${OPENVAULT_MACOS_CORE_PROFILE:=$val}" ;;
    esac
  done < "$LOCAL_SIGNING_CONFIG"
fi

PROFILE="local"
SELF_SIGNED=0
SIGNING_DIR="${HOME}/Library/Application Support/OpenVault Signing"
OUTPUT_DIR="build/releases"
TEAM_ID="${OPENVAULT_DEVELOPMENT_TEAM:-}"
BUNDLE_ID="${OPENVAULT_BUNDLE_ID:-dev.moooyo.openvault}"
SIGN_IDENTITY="${OPENVAULT_SIGN_IDENTITY:-}"
NOTARIZE_PROFILE="${OPENVAULT_NOTARIZE_PROFILE:-}"
MACOS_APP_PROFILE="${OPENVAULT_MACOS_APP_PROFILE:-}"
MACOS_AUTOFILL_PROFILE="${OPENVAULT_MACOS_AUTOFILL_PROFILE:-}"
MACOS_CORE_PROFILE="${OPENVAULT_MACOS_CORE_PROFILE:-}"
ALLOW_PROVISIONING_UPDATES=1
INSTALL_APP=0
INSTALL_DIR="/Applications"
ARCHS="arm64"
SKIP_TESTS=0

usage() {
  cat <<'EOF'
Usage: export-macos.sh [options]
  --profile local|signed     Build profile (default: local)
  --self-signed              (local) Sign with local self-signed identity in --signing-dir
  --signing-dir DIR          Directory holding local signing keychain and requirement
  --team TEAM_ID             (signed) Apple Developer Team ID (or OPENVAULT_DEVELOPMENT_TEAM / .openvault.signing.local)
  --bundle-id ID             (signed) Base Bundle ID prefix (default: dev.moooyo.openvault)
  --sign-identity ID         (signed) Explicit signing identity override (switches to Manual signing)
  --app-profile NAME         (signed) Manual provisioning profile name/UUID for OpenVault (macOS)
  --autofill-profile NAME    (signed) Manual provisioning profile name/UUID for OpenVaultAutoFill-macOS
  --core-profile NAME        (signed) Manual provisioning profile name/UUID for OpenVaultCore (XPC)
  --notarize-profile NAME    (signed) notarytool keychain profile for notarization + stapling
  --no-provisioning-updates  (signed) Disable xcodebuild -allowProvisioningUpdates (for offline/manual profiles)
  --install                  Install verified OpenVault.app into --install-dir (default: /Applications)
  --install-dir DIR          Destination folder for --install (default: /Applications)
  --archs "arm64"|"arm64 x86_64"  Target architectures (default: arm64)
  --output-dir DIR           Destination directory for verified release ZIP (default: build/releases)
  --skip-tests               Skip pre-package swift test gate
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --self-signed) SELF_SIGNED=1; shift ;;
    --signing-dir) SIGNING_DIR="$2"; shift 2 ;;
    --team) TEAM_ID="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --app-profile) MACOS_APP_PROFILE="$2"; shift 2 ;;
    --autofill-profile) MACOS_AUTOFILL_PROFILE="$2"; shift 2 ;;
    --core-profile) MACOS_CORE_PROFILE="$2"; shift 2 ;;
    --notarize-profile) NOTARIZE_PROFILE="$2"; shift 2 ;;
    --no-provisioning-updates) ALLOW_PROVISIONING_UPDATES=0; shift ;;
    --install) INSTALL_APP=1; shift ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --archs) ARCHS="$2"; shift 2 ;;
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

if [[ "$PROFILE" == "signed" && -z "$TEAM_ID" ]]; then
  echo "--profile signed requires --team TEAM_ID, OPENVAULT_DEVELOPMENT_TEAM, or .openvault.signing.local." >&2
  exit 1
fi

if [[ "$PROFILE" == "signed" && "$SELF_SIGNED" -eq 1 ]]; then
  echo "--self-signed applies only to --profile local." >&2
  exit 1
fi

HAS_MANUAL_PROFILES=0
if [[ -n "$MACOS_APP_PROFILE" || -n "$MACOS_AUTOFILL_PROFILE" || -n "$MACOS_CORE_PROFILE" ]]; then
  HAS_MANUAL_PROFILES=1
  # Under Option A, OpenVault.app holds only unrestricted entitlements (app-sandbox + user-selected files),
  # so OPENVAULT_MACOS_APP_PROFILE is optional while Core and AutoFill profiles remain required.
  if [[ "$PROFILE" == "signed" ]] && [[ -z "$MACOS_AUTOFILL_PROFILE" || -z "$MACOS_CORE_PROFILE" ]]; then
    echo "Manual macOS signing requires OPENVAULT_MACOS_AUTOFILL_PROFILE and OPENVAULT_MACOS_CORE_PROFILE (OPENVAULT_MACOS_APP_PROFILE is optional)." >&2
    exit 1
  fi
fi

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE

cd "$REPO_ROOT"

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "Refusing to package a dirty working tree. Commit or stash tracked changes first." >&2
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
ORIG_STTY=""
if [[ -t 0 ]]; then
  ORIG_STTY="$(stty -g 2>/dev/null || true)"
fi

cleanup() {
  if [[ -n "$ORIG_STTY" ]]; then
    stty "$ORIG_STTY" 2>/dev/null || true
  fi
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
BUILD_ARGS=(
  -project "$SRC_DIR/OpenVault.xcodeproj"
  -scheme OpenVault
  -configuration Release
  -destination "platform=macOS"
  -derivedDataPath "$DERIVED"
  -onlyUsePackageVersionsFromResolvedFile
  "ARCHS=$ARCHS"
  ONLY_ACTIVE_ARCH=NO
)

if [[ "$PROFILE" == "signed" ]]; then
  BUILD_ARGS+=("DEVELOPMENT_TEAM=$TEAM_ID" "OPENVAULT_BUNDLE_ID=$BUNDLE_ID")
  if [[ -n "$SIGN_IDENTITY" || "$HAS_MANUAL_PROFILES" -eq 1 ]]; then
    BUILD_ARGS+=("CODE_SIGN_STYLE=Manual")
    if [[ -n "$SIGN_IDENTITY" ]]; then
      BUILD_ARGS+=("CODE_SIGN_IDENTITY=$SIGN_IDENTITY")
    else
      BUILD_ARGS+=("CODE_SIGN_IDENTITY=Apple Development")
    fi
    if [[ "$HAS_MANUAL_PROFILES" -eq 1 ]]; then
      BUILD_ARGS+=(
        "OPENVAULT_MACOS_APP_PROFILE=$MACOS_APP_PROFILE"
        "OPENVAULT_MACOS_AUTOFILL_PROFILE=$MACOS_AUTOFILL_PROFILE"
        "OPENVAULT_MACOS_CORE_PROFILE=$MACOS_CORE_PROFILE"
      )
    fi
  elif [[ "$ALLOW_PROVISIONING_UPDATES" -eq 1 ]]; then
    BUILD_ARGS+=(-allowProvisioningUpdates)
  fi
fi

echo "==> Building OpenVault ($PROFILE profile, archs=$ARCHS)..."
xcodebuild "${BUILD_ARGS[@]}" build

APP_PATH="$DERIVED/Build/Products/Release/OpenVault.app"
XPC_PATH="$APP_PATH/Contents/XPCServices/OpenVaultCore.xpc"
test -d "$APP_PATH" || { echo "Missing built app at $APP_PATH" >&2; exit 1; }
test -d "$XPC_PATH" || { echo "Missing embedded XPC service at $XPC_PATH" >&2; exit 1; }

if [[ "$PROFILE" == "local" && "$SELF_SIGNED" -eq 1 ]]; then
  KEYCHAIN_SRC="$SIGNING_DIR/OpenVault Local Signing.keychain"
  REQ_FILE="$SIGNING_DIR/Production Designated Requirement.txt"
  test -f "$KEYCHAIN_SRC" || { echo "Missing signing keychain: $KEYCHAIN_SRC" >&2; exit 1; }
  test -f "$REQ_FILE" || { echo "Missing requirement file: $REQ_FILE" >&2; exit 1; }

  TEMP_KEYCHAIN="$WORK_DIR/signing.keychain-db"
  cp "$KEYCHAIN_SRC" "$TEMP_KEYCHAIN"
  chmod 0600 "$TEMP_KEYCHAIN"
  echo "==> Unlocking temporary copy of local signing keychain..."
  security unlock-keychain "$TEMP_KEYCHAIN"

  IDENTITY_SHA="$(security find-identity -v -p codesigning "$TEMP_KEYCHAIN" | awk 'NR==1{print $2}')"
  test -n "$IDENTITY_SHA" || { echo "No valid code-signing identity found in $KEYCHAIN_SRC" >&2; exit 1; }
  REQ_SPEC="$(sed -n 's/^designated => //p' "$REQ_FILE" | head -n 1)"
  test -n "$REQ_SPEC" || { echo "Invalid designated requirement file: $REQ_FILE" >&2; exit 1; }

  echo "==> Re-signing OpenVaultCore.xpc and OpenVault.app with local identity..."
  codesign --force --options runtime --timestamp=none \
    --keychain "$TEMP_KEYCHAIN" --sign "$IDENTITY_SHA" \
    --entitlements "$SRC_DIR/Config/Entitlements/OpenVaultCore-xpc-local.entitlements" \
    --enforce-constraint-validity \
    --library-constraint "$SRC_DIR/Config/Entitlements/Libraries.coderequirement" \
    "$XPC_PATH"

  codesign --force --options runtime --timestamp=none \
    --keychain "$TEMP_KEYCHAIN" --sign "$IDENTITY_SHA" \
    --entitlements "$SRC_DIR/Config/Entitlements/OpenVault-macOS-local.entitlements" \
    --requirements "=designated => $REQ_SPEC" \
    "$APP_PATH"
fi

echo "==> Verifying bundle signatures..."
codesign --verify --deep --strict --verbose=2 "$APP_PATH"
codesign --verify --deep --strict --verbose=2 "$XPC_PATH"
if [[ "$PROFILE" == "signed" ]]; then
  AUTOFILL_PATH="$APP_PATH/Contents/PlugIns/OpenVaultAutoFill.appex"
  test -d "$AUTOFILL_PATH" || { echo "Missing signed macOS AutoFill extension at $AUTOFILL_PATH" >&2; exit 1; }
  codesign --verify --deep --strict --verbose=2 "$AUTOFILL_PATH"
fi

echo "==> Verifying Option A zero-privilege security boundaries..."
"$SRC_DIR/Scripts/verify-security-boundaries.sh" --app "$APP_PATH"

SUFFIX="$PROFILE"
if [[ "$PROFILE" == "local" && "$SELF_SIGNED" -eq 1 ]]; then
  SUFFIX="local-self-signed"
fi

STAGED_ZIP="$WORK_DIR/OpenVault-${SUFFIX}-${SHORT_SHA}.zip"
FINAL_ZIP="$OUTPUT_ABS/OpenVault-${SUFFIX}-${SHORT_SHA}.zip"
ditto -c -k --keepParent "$APP_PATH" "$STAGED_ZIP"

if [[ "$PROFILE" == "signed" && -n "$NOTARIZE_PROFILE" ]]; then
  echo "==> Submitting for notarization using profile '$NOTARIZE_PROFILE'..."
  xcrun notarytool submit "$STAGED_ZIP" --keychain-profile "$NOTARIZE_PROFILE" --wait
  xcrun stapler staple "$APP_PATH"
  rm -f "$STAGED_ZIP"
  ditto -c -k --keepParent "$APP_PATH" "$STAGED_ZIP"
fi

VERIFY_DIR="$WORK_DIR/verify"
mkdir -p "$VERIFY_DIR"
ditto -x -k "$STAGED_ZIP" "$VERIFY_DIR"
codesign --verify --deep --strict "$VERIFY_DIR/OpenVault.app"

cp "$STAGED_ZIP" "$FINAL_ZIP.tmp.$$"
mv -f "$FINAL_ZIP.tmp.$$" "$FINAL_ZIP"

echo "==> Exported verified release archive: $FINAL_ZIP"

if [[ "$INSTALL_APP" -eq 1 ]]; then
  mkdir -p "$INSTALL_DIR"
  DEST_APP="$INSTALL_DIR/OpenVault.app"
  echo "==> Installing verified OpenVault.app to $DEST_APP..."
  rm -rf "$DEST_APP"
  ditto "$VERIFY_DIR/OpenVault.app" "$DEST_APP"
  codesign --verify --deep --strict "$DEST_APP"
  /System/Library/Frameworks/CoreServices.framework/Versions/Current/Frameworks/LaunchServices.framework/Versions/Current/Support/lsregister -f -R "$DEST_APP" >/dev/null 2>&1 || true
  if [[ "$PROFILE" == "signed" && -d "$DEST_APP/Contents/PlugIns/OpenVaultAutoFill.appex" ]]; then
    pluginkit -a "$DEST_APP/Contents/PlugIns/OpenVaultAutoFill.appex" >/dev/null 2>&1 || true
  fi
  echo "==> Installed verified app: $DEST_APP"
fi
