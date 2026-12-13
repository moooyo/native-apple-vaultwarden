#!/usr/bin/env bash
set -euo pipefail

# OpenVault unified dual-platform UI visual & behavioral regression runner.
#
# Usage:
#   ./Scripts/test-ui-regression.sh [--mac-only | --ios-only] [--output-dir DIR]
#
# Environment overrides:
#   OPENVAULT_IPHONE_SIM_ID   Explicit iPhone Simulator UDID for iOS XCUITests
#   OPENVAULT_IPAD_SIM_ID     Explicit iPad Simulator UDID for iPadOS XCUITests

RUN_MAC=1
RUN_IOS=1
OUTPUT_DIR=""

usage() {
  cat <<'EOF'
Usage: test-ui-regression.sh [options]
  --mac-only           Run only the macOS offscreen harness (OpenVault-MacReview)
  --ios-only           Run only the iOS/iPadOS XCUITest suite and PNG export
  --output-dir DIR     Persist exported PNGs and manifests into DIR
                       (default: temporary directory cleaned up on exit)
  -h, --help           Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mac-only)
      RUN_MAC=1
      RUN_IOS=0
      shift
      ;;
    --ios-only)
      RUN_MAC=0
      RUN_IOS=1
      shift
      ;;
    --output-dir)
      if [[ $# -lt 2 ]]; then
        echo "Missing argument for --output-dir" >&2
        exit 2
      fi
      OUTPUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

command -v xcodegen >/dev/null 2>&1 || { echo "xcodegen not found on PATH" >&2; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { echo "xcodebuild not found" >&2; exit 1; }

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/openvault-ui-regression.XXXXXX")"
GENERATED_MAC_PROJ=0
GENERATED_IOS_PROJ=0

MAC_PROJ="$REPO_ROOT/Tests/Interface/macOS/MacReview.xcodeproj"
IOS_PROJ="$REPO_ROOT/Tests/Interface/iOS/InterfaceChecks.xcodeproj"

if [[ -n "$OUTPUT_DIR" ]]; then
  mkdir -p "$OUTPUT_DIR"
  OUT_ABS="$(cd "$OUTPUT_DIR" && pwd)"
else
  OUT_ABS="$WORK_DIR/output"
  mkdir -p "$OUT_ABS"
fi

cleanup() {
  if [[ "$GENERATED_MAC_PROJ" -eq 1 ]]; then
    rm -rf "$MAC_PROJ"
  fi
  if [[ "$GENERATED_IOS_PROJ" -eq 1 ]]; then
    rm -rf "$IOS_PROJ"
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

seed_package_resolved() {
  local project_path="$1"
  if [[ -f "$REPO_ROOT/Package.resolved" ]]; then
    mkdir -p "$project_path/project.xcworkspace/xcshareddata/swiftpm"
    cp "$REPO_ROOT/Package.resolved" "$project_path/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
  fi
}

select_simulator_udid() {
  local family="$1"
  python3 - "$family" <<'PY'
import json
import subprocess
import sys

family = sys.argv[1].lower()
raw = subprocess.check_output(
    ["xcrun", "simctl", "list", "devices", "available", "-j"],
    text=True,
)
data = json.loads(raw)

candidates = []
for runtime, devices in data.get("devices", {}).items():
    if "iOS" not in runtime:
        continue
    for device in devices:
        if not device.get("isAvailable", False):
            continue
        name = device.get("name", "")
        if family == "iphone" and "iPhone" in name:
            candidates.append((runtime, name, device["udid"], device.get("state") == "Booted"))
        elif family == "ipad" and "iPad" in name:
            candidates.append((runtime, name, device["udid"], device.get("state") == "Booted"))

if not candidates:
    sys.exit(1)

# Prefer newest iOS runtime, then booted state, then Pro / standard models.
candidates.sort(key=lambda item: (item[0], item[3], "Pro" in item[1], item[1]), reverse=True)
print(candidates[0][2])
PY
}

if [[ "$RUN_MAC" -eq 1 ]]; then
  echo "==> [macOS] Generating Tests/Interface/macOS/MacReview.xcodeproj..."
  xcodegen generate \
    --spec "$REPO_ROOT/Tests/Interface/macOS/project.yml" \
    --project "$REPO_ROOT/Tests/Interface/macOS"
  GENERATED_MAC_PROJ=1
  seed_package_resolved "$MAC_PROJ"

  MAC_DERIVED="$WORK_DIR/mac-derived"
  echo "==> [macOS] Building OpenVault-MacReview (Release)..."
  xcodebuild \
    -skipMacroValidation \
    -project "$MAC_PROJ" \
    -scheme OpenVault-MacReview \
    -configuration Release \
    -destination "platform=macOS" \
    -derivedDataPath "$MAC_DERIVED" \
    -onlyUsePackageVersionsFromResolvedFile \
    build

  MAC_BIN="$MAC_DERIVED/Build/Products/Release/OpenVault-MacReview.app/Contents/MacOS/OpenVault-MacReview"
  test -x "$MAC_BIN" || { echo "Missing OpenVault-MacReview binary at $MAC_BIN" >&2; exit 1; }

  echo "==> [macOS] Running OpenVault-MacReview --check-all..."
  "$MAC_BIN" --check-all --output-dir "$OUT_ABS/mac"
fi

if [[ "$RUN_IOS" -eq 1 ]]; then
  echo "==> [iOS/iPadOS] Generating Tests/Interface/iOS/InterfaceChecks.xcodeproj..."
  xcodegen generate \
    --spec "$REPO_ROOT/Tests/Interface/iOS/project.yml" \
    --project "$REPO_ROOT/Tests/Interface/iOS"
  GENERATED_IOS_PROJ=1
  seed_package_resolved "$IOS_PROJ"

  IPHONE_ID="${OPENVAULT_IPHONE_SIM_ID:-$(select_simulator_udid iphone)}"
  IPAD_ID="${OPENVAULT_IPAD_SIM_ID:-$(select_simulator_udid ipad)}"
  test -n "$IPHONE_ID" || { echo "No available iPhone simulator found." >&2; exit 1; }
  test -n "$IPAD_ID" || { echo "No available iPad simulator found." >&2; exit 1; }

  IOS_DERIVED="$WORK_DIR/ios-derived"
  IPHONE_RESULT="$WORK_DIR/ios-iphone.xcresult"
  IPAD_RESULT="$WORK_DIR/ios-ipad.xcresult"

  echo "==> [iOS] Running iPhone UI regression tests on simulator $IPHONE_ID..."
  xcodebuild \
    -skipMacroValidation \
    -project "$IOS_PROJ" \
    -scheme InterfaceChecks \
    -configuration Debug \
    -destination "platform=iOS Simulator,id=$IPHONE_ID" \
    -parallel-testing-enabled NO \
    -derivedDataPath "$IOS_DERIVED" \
    -resultBundlePath "$IPHONE_RESULT" \
    -onlyUsePackageVersionsFromResolvedFile \
    -only-testing:OpenVaultUITests/PhoneRegressionTests \
    -only-testing:OpenVaultUITests/AccessibilityAndThemeTests \
    test

  echo "==> [iPadOS] Running iPad UI regression tests on simulator $IPAD_ID..."
  xcodebuild \
    -skipMacroValidation \
    -project "$IOS_PROJ" \
    -scheme InterfaceChecks \
    -configuration Debug \
    -destination "platform=iOS Simulator,id=$IPAD_ID" \
    -parallel-testing-enabled NO \
    -derivedDataPath "$IOS_DERIVED" \
    -resultBundlePath "$IPAD_RESULT" \
    -onlyUsePackageVersionsFromResolvedFile \
    -only-testing:OpenVaultUITests/PadRegressionTests \
    -only-testing:OpenVaultUITests/AccessibilityAndThemeTests \
    test

  echo "==> [iOS/iPadOS] Exporting and verifying screenshot boards..."
  python3 "$REPO_ROOT/Tests/Interface/export_review.py" \
    --output "$OUT_ABS/ios" \
    "$IPHONE_RESULT" \
    "$IPAD_RESULT"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  echo "==> UI regression suite PASSED. Artifacts saved in: $OUT_ABS"
else
  echo "==> UI regression suite PASSED."
fi
