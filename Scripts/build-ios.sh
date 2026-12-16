#!/usr/bin/env bash
set -euo pipefail

# OpenVault signed-only iOS / iPadOS build, IPA export & device-install script.
#
# Usage:
#   ./Scripts/build-ios.sh [--team TEAM_ID] [--bundle-id ID] [--destination device|simulator] [--ipa] [--export-method app-store-connect|development|ad-hoc] [--device UDID] [--install] [--skip-tests]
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

DESTINATION="device"
CONFIGURATION="Release"
TEAM_ID="${OPENVAULT_DEVELOPMENT_TEAM:-}"
BUNDLE_ID="${OPENVAULT_BUNDLE_ID:-dev.moooyo.openvault}"
SIGN_IDENTITY="${OPENVAULT_SIGN_IDENTITY:-}"
IOS_APP_PROFILE="${OPENVAULT_IOS_APP_PROFILE:-}"
IOS_AUTOFILL_PROFILE="${OPENVAULT_IOS_AUTOFILL_PROFILE:-}"
ALLOW_PROVISIONING_UPDATES=1
DEVICE_ID=""
INSTALL_TO_DEVICE=0
EXPORT_IPA=0
EXPORT_METHOD="development"
OUTPUT_DIR="build/ios"
SKIP_TESTS=0

usage() {
  cat <<'EOF'
Usage: build-ios.sh [options]
  --destination device|simulator Build target (default: device)
  --configuration Debug|Release Build configuration (default: Release)
  --team TEAM_ID                Apple Developer Team ID (or OPENVAULT_DEVELOPMENT_TEAM / .openvault.signing.local)
  --bundle-id ID                Base Bundle ID prefix (default: dev.moooyo.openvault)
  --sign-identity ID            Explicit signing identity override (switches to Manual signing)
  --app-profile NAME            Manual provisioning profile name/UUID for OpenVault-iOS
  --autofill-profile NAME       Manual provisioning profile name/UUID for OpenVaultAutoFill-iOS
  --no-provisioning-updates     Disable xcodebuild -allowProvisioningUpdates
  --ipa                         Archive and export a distributable .ipa via xcodebuild archive + -exportArchive
  --export-method METHOD        IPA export method: app-store-connect|development|ad-hoc (default: development)
  --device UDID_OR_NAME         Physical iOS device identifier for --install (auto-detects single connected device if omitted)
  --install                     Install built OpenVault.app onto a connected iOS device via xcrun devicectl
  --output-dir DIR              Destination directory for verified app bundle or .ipa (default: build/ios)
  --skip-tests                  Skip pre-build swift test gate
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --destination) DESTINATION="$2"; shift 2 ;;
    --configuration) CONFIGURATION="$2"; shift 2 ;;
    --team) TEAM_ID="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --app-profile) IOS_APP_PROFILE="$2"; shift 2 ;;
    --autofill-profile) IOS_AUTOFILL_PROFILE="$2"; shift 2 ;;
    --no-provisioning-updates) ALLOW_PROVISIONING_UPDATES=0; shift ;;
    --ipa) EXPORT_IPA=1; shift ;;
    --export-method) EXPORT_METHOD="$2"; shift 2 ;;
    --device) DEVICE_ID="$2"; shift 2 ;;
    --install) INSTALL_TO_DEVICE=1; shift ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$DESTINATION" != "device" && "$DESTINATION" != "simulator" ]]; then
  echo "Invalid --destination '$DESTINATION' (expected 'device' or 'simulator')." >&2
  exit 1
fi

if [[ "$EXPORT_METHOD" != "app-store-connect" && "$EXPORT_METHOD" != "development" && "$EXPORT_METHOD" != "ad-hoc" ]]; then
  echo "Invalid --export-method '$EXPORT_METHOD' (expected 'app-store-connect', 'development', or 'ad-hoc')." >&2
  exit 1
fi

if [[ "$EXPORT_IPA" -eq 1 && "$DESTINATION" != "device" ]]; then
  echo "--ipa requires --destination device." >&2
  exit 1
fi

if [[ "$INSTALL_TO_DEVICE" -eq 1 && "$DESTINATION" != "device" ]]; then
  echo "--install requires --destination device." >&2
  exit 1
fi

if [[ "$DESTINATION" == "device" && -z "$TEAM_ID" ]]; then
  echo "--destination device requires --team TEAM_ID, OPENVAULT_DEVELOPMENT_TEAM, or .openvault.signing.local." >&2
  exit 1
fi

HAS_MANUAL_PROFILES=0
if [[ -n "$IOS_APP_PROFILE" || -n "$IOS_AUTOFILL_PROFILE" ]]; then
  HAS_MANUAL_PROFILES=1
  if [[ "$DESTINATION" == "device" ]] && [[ -z "$IOS_APP_PROFILE" || -z "$IOS_AUTOFILL_PROFILE" ]]; then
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

echo "==> Verifying V9 security boundaries..."
./Scripts/verify-security-boundaries.sh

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

SPEC_FILE="project.yml"
echo "==> Generating Xcode project from $SPEC_FILE..."
(
  cd "$SRC_DIR"
  OPENVAULT_DEVELOPMENT_TEAM="$TEAM_ID" OPENVAULT_BUNDLE_ID="$BUNDLE_ID" \
    xcodegen generate --spec "$SPEC_FILE" --project .
  if [[ -f "$REPO_ROOT/Package.resolved" ]]; then
    mkdir -p OpenVault.xcodeproj/project.xcworkspace/xcshareddata/swiftpm
    cp "$REPO_ROOT/Package.resolved" OpenVault.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved
  fi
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
  -skipMacroValidation
  "OPENVAULT_BUNDLE_ID=$BUNDLE_ID"
)

if [[ -n "$TEAM_ID" ]]; then
  BUILD_ARGS+=("DEVELOPMENT_TEAM=$TEAM_ID")
fi

SIGNING_STYLE="automatic"
RESOLVED_SIGN_IDENTITY=""
if [[ "$DESTINATION" == "device" && ( -n "$SIGN_IDENTITY" || "$HAS_MANUAL_PROFILES" -eq 1 ) ]]; then
  SIGNING_STYLE="manual"
  BUILD_ARGS+=("CODE_SIGN_STYLE=Manual")
  if [[ -n "$SIGN_IDENTITY" ]]; then
    RESOLVED_SIGN_IDENTITY="$SIGN_IDENTITY"
  elif [[ "$EXPORT_IPA" -eq 1 && ( "$EXPORT_METHOD" == "app-store-connect" || "$EXPORT_METHOD" == "ad-hoc" ) ]]; then
    RESOLVED_SIGN_IDENTITY="Apple Distribution"
  else
    RESOLVED_SIGN_IDENTITY="Apple Development"
  fi
  BUILD_ARGS+=("CODE_SIGN_IDENTITY=$RESOLVED_SIGN_IDENTITY")
  if [[ "$HAS_MANUAL_PROFILES" -eq 1 ]]; then
    BUILD_ARGS+=(
      "OPENVAULT_IOS_APP_PROFILE=$IOS_APP_PROFILE"
      "OPENVAULT_IOS_AUTOFILL_PROFILE=$IOS_AUTOFILL_PROFILE"
    )
  fi
elif [[ "$DESTINATION" == "device" && "$ALLOW_PROVISIONING_UPDATES" -eq 1 ]]; then
  BUILD_ARGS+=(-allowProvisioningUpdates)
fi

INSTALL_TARGET=""
if [[ "$EXPORT_IPA" -eq 1 ]]; then
  ARCHIVE_PATH="$WORK_DIR/OpenVault-iOS.xcarchive"
  EXPORT_DIR="$WORK_DIR/ipa-export"
  EXPORT_OPTIONS="$WORK_DIR/ExportOptions.plist"

  echo "==> Archiving OpenVault-iOS (config=$CONFIGURATION, exportMethod=$EXPORT_METHOD, signingStyle=$SIGNING_STYLE)..."
  xcodebuild "${BUILD_ARGS[@]}" -archivePath "$ARCHIVE_PATH" archive

  python3 -I - "$EXPORT_OPTIONS" "$EXPORT_METHOD" "$TEAM_ID" "$SIGNING_STYLE" "$RESOLVED_SIGN_IDENTITY" "$BUNDLE_ID" "$IOS_APP_PROFILE" "$IOS_AUTOFILL_PROFILE" <<'PY'
import plistlib, sys

out_path, method, team_id, signing_style, sign_cert, bundle_id, app_prof, autofill_prof = sys.argv[1:9]
options: dict = {
    "method": method,
    "signingStyle": signing_style,
    "teamID": team_id,
}
if signing_style == "manual":
    if sign_cert:
        options["signingCertificate"] = sign_cert
    profiles: dict[str, str] = {}
    if app_prof:
        profiles[bundle_id] = app_prof
    if autofill_prof:
        profiles[f"{bundle_id}.autofill"] = autofill_prof
    if profiles:
        options["provisioningProfiles"] = profiles

with open(out_path, "wb") as fh:
    plistlib.dump(options, fh, fmt=plistlib.FMT_XML)
PY

  EXPORT_ARGS=(
    -exportArchive
    -archivePath "$ARCHIVE_PATH"
    -exportPath "$EXPORT_DIR"
    -exportOptionsPlist "$EXPORT_OPTIONS"
  )
  if [[ "$SIGNING_STYLE" == "automatic" && "$ALLOW_PROVISIONING_UPDATES" -eq 1 ]]; then
    EXPORT_ARGS+=(-allowProvisioningUpdates)
  fi

  echo "==> Exporting OpenVault-iOS .ipa (method=$EXPORT_METHOD)..."
  xcodebuild "${EXPORT_ARGS[@]}"

  STAGED_IPA="$EXPORT_DIR/OpenVault.ipa"
  if [[ ! -f "$STAGED_IPA" ]]; then
    STAGED_IPA="$(find "$EXPORT_DIR" -maxdepth 1 -name '*.ipa' | head -n 1 || true)"
  fi
  test -f "$STAGED_IPA" || { echo "Missing exported .ipa in $EXPORT_DIR" >&2; exit 1; }

  VERIFY_IPA_DIR="$WORK_DIR/verify-ipa"
  mkdir -p "$VERIFY_IPA_DIR"
  ditto -x -k "$STAGED_IPA" "$VERIFY_IPA_DIR"
  EXTRACTED_APP="$VERIFY_IPA_DIR/Payload/OpenVault.app"
  EXTRACTED_AUTOFILL="$EXTRACTED_APP/PlugIns/OpenVaultAutoFill.appex"
  test -d "$EXTRACTED_APP" || { echo "Exported .ipa is missing Payload/OpenVault.app" >&2; exit 1; }
  test -d "$EXTRACTED_AUTOFILL" || { echo "Exported .ipa is missing embedded OpenVaultAutoFill.appex" >&2; exit 1; }

  echo "==> Verifying exported .ipa bundle signatures..."
  codesign --verify --deep --strict --verbose=2 "$EXTRACTED_APP"
  codesign --verify --deep --strict --verbose=2 "$EXTRACTED_AUTOFILL"

  OUT_IPA="$OUTPUT_ABS/OpenVault-iOS-${EXPORT_METHOD}-${SHORT_SHA}.ipa"
  cp "$STAGED_IPA" "$OUT_IPA.tmp.$$"
  mv -f "$OUT_IPA.tmp.$$" "$OUT_IPA"
  echo "==> Exported verified iOS IPA: $OUT_IPA"
  INSTALL_TARGET="$EXTRACTED_APP"
else
  echo "==> Building OpenVault-iOS (destination=$DESTINATION, config=$CONFIGURATION)..."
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

  OUT_APP="$OUTPUT_ABS/OpenVault-iOS-signed-${DESTINATION}-${SHORT_SHA}.app"
  rm -rf "$OUT_APP"
  ditto "$APP_PATH" "$OUT_APP"
  echo "==> Exported iOS app bundle: $OUT_APP"
  INSTALL_TARGET="$OUT_APP"
fi

if [[ "$INSTALL_TO_DEVICE" -eq 1 ]]; then
  if [[ -z "$DEVICE_ID" ]]; then
    JSON_FILE="$WORK_DIR/devices.json"
    xcrun devicectl list devices --json-output "$JSON_FILE" >/dev/null
    DEVICE_ID="$(python3 -I - "$JSON_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
active = []
paired_physical = []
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
    paired_physical.append(ident)
    if conn.get("tunnelState") in ("connected", "available"):
        active.append(ident)
if len(active) == 1:
    print(active[0])
elif len(paired_physical) == 1:
    print(paired_physical[0])
PY
)"
    if [[ -z "$DEVICE_ID" ]]; then
      echo "Could not auto-detect a single connected iOS device. Re-run with --device <UDID> (see 'xcrun devicectl list devices')." >&2
      exit 1
    fi
  fi

  echo "==> Installing $INSTALL_TARGET onto device $DEVICE_ID..."
  xcrun devicectl device install app --device "$DEVICE_ID" "$INSTALL_TARGET"
  echo "==> Installed successfully onto device $DEVICE_ID."
fi
