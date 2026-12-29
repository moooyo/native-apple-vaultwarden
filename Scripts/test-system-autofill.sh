#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: Scripts/test-system-autofill.sh prepare|test DEVICE_UDID' \
    'prepare: build, verify isolation, and install only OpenVault AutoFill Lab.' \
    'test: build and verify isolation, then run the Safari acceptance test on the prepared device.' \
    'Required: OPENVAULT_DEVELOPMENT_TEAM, OPENVAULT_LAB_APP_PROFILE,' \
    '          OPENVAULT_LAB_EXTENSION_PROFILE.' \
    'For test: OPENVAULT_LAB_RUNNER_PROFILE, OPENVAULT_AUTOFILL_FORM_URL (the disposable HTTPS form).'
}
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
if [[ $# != 2 || ( "$1" != prepare && "$1" != test ) || ! "$2" =~ ^[0-9A-Fa-f]+-[0-9A-Fa-f]+$ ]]; then usage >&2; exit 2; fi
mode=$1 device=$2
: "${OPENVAULT_DEVELOPMENT_TEAM:?Set the Apple development team for the lab profiles.}"
: "${OPENVAULT_LAB_APP_PROFILE:?Set the isolated app profile name or UUID.}"
: "${OPENVAULT_LAB_EXTENSION_PROFILE:?Set the isolated AutoFill extension profile name or UUID.}"
if [[ "$mode" == test ]]; then
  : "${OPENVAULT_LAB_RUNNER_PROFILE:?Set the isolated XCTest runner profile name or UUID.}"
  if [[ ! "${OPENVAULT_AUTOFILL_FORM_URL:-}" =~ ^https://openvault-lab\.zshrc\.dev(/[A-Za-z0-9._-]+)?/form$ ]]; then
    printf '%s\n' 'Set OPENVAULT_AUTOFILL_FORM_URL to the disposable HTTPS form on openvault-lab.zshrc.dev.' >&2
    exit 2
  fi
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE
lab_id=dev.moooyo.openvault.autofill-lab
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Versions/Current/Frameworks/LaunchServices.framework/Versions/Current/Support/lsregister"
mkdir -p "$root/build"
touch "$root/build/.metadata_never_index"
derived="$root/build/AutoFillLabDerivedData"
source_packages="$root/build/DerivedData/SourcePackages"
products="$derived/Build/Products"

umask 077
scratch="$(mktemp -d "${TMPDIR:-/tmp}/openvault-device-autofill.XXXXXX")"
cleanup() {
  if [[ -d "$products" ]]; then
    while IFS= read -r stale_bundle; do
      [[ -n "$stale_bundle" ]] || continue
      "$LSREGISTER" -u "$stale_bundle" >/dev/null 2>&1 || true
      rm -rf "$stale_bundle"
    done < <(find "$products" -maxdepth 2 \( -name "*.app" -o -name "*.appex" \) 2>/dev/null)
    rm -f "$products"/*.xctestrun
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ln -s "$root/Package.swift" "$root/Package.resolved" "$root/Sources" "$root/Tests" "$root/Config" "$scratch/"
cp -R "$root/App" "$scratch/App"
# Reuse the production spec without changing its build or signing settings.
cp "$root/project.yml" "$scratch/project.yml"
cp "$root/Tests/SystemAutoFill/project.yml" "$scratch/lab.yml"
/usr/libexec/PlistBuddy -c 'Set :CFBundleDisplayName OpenVault AutoFill Lab' "$scratch/App/iOS/App/Info-iOS.plist"
/usr/libexec/PlistBuddy -c 'Set :CFBundleDisplayName OpenVault AutoFill Lab' "$scratch/App/AutoFill/Info-AutoFill-iOS.plist"

xcodegen generate --spec "$scratch/lab.yml" --project-root "$scratch" --project "$scratch"
project="$scratch/OpenVaultAutoFillLab.xcodeproj"
args=(
  -project "$project"
  -configuration Debug
  -destination "platform=iOS,id=$device"
  -derivedDataPath "$derived"
  -clonedSourcePackagesDirPath "$source_packages"
  "OPENVAULT_BUNDLE_ID=$lab_id"
  "DEVELOPMENT_TEAM=$OPENVAULT_DEVELOPMENT_TEAM"
  CODE_SIGN_STYLE=Manual
  'CODE_SIGN_IDENTITY=Apple Development'
  "OPENVAULT_IOS_APP_PROFILE=$OPENVAULT_LAB_APP_PROFILE"
  "OPENVAULT_IOS_AUTOFILL_PROFILE=$OPENVAULT_LAB_EXTENSION_PROFILE"
)
if [[ "$mode" == prepare ]]; then
  xcodebuild "${args[@]}" -scheme OpenVault-iOS build
else
  rm -f "$products"/*.xctestrun
  args+=("OPENVAULT_AUTOFILL_RUNNER_PROFILE=$OPENVAULT_LAB_RUNNER_PROFILE")
  xcodebuild "${args[@]}" -scheme AutoFillDeviceUITests build-for-testing
fi

app="$products/Debug-iphoneos/OpenVault.app"
extension="$app/PlugIns/OpenVaultAutoFill.appex"
verify() {
  local bundle=$1 expected=$2 role=$3
  codesign --verify --strict "$bundle"
  codesign -d --entitlements :- "$bundle" > "$scratch/entitlements.plist" 2>/dev/null
  python3 -I "$root/Tests/SystemAutoFill/verify-signing.py" "$bundle/Info.plist" "$scratch/entitlements.plist" "$expected" "$lab_id" "$role"
}
verify "$app" "$lab_id" app
verify "$extension" "$lab_id.autofill" extension

if [[ "$mode" == prepare ]]; then
  xcrun devicectl device install app --device "$device" "$app"
  printf '%s\n' 'Installed the independent lab app. Prepare its disposable vault and enable its system AutoFill provider before running test.'
else
  verify "$products/Debug-iphoneos/AutoFillDeviceUITests-Runner.app" "$lab_id.uitests.xctrunner" runner
  set -- "$products"/*.xctestrun
  [[ $# == 1 && -f "$1" ]]
  TEST_RUNNER_OPENVAULT_AUTOFILL_FORM_URL="$OPENVAULT_AUTOFILL_FORM_URL" \
    xcodebuild test-without-building -xctestrun "$1" -destination "platform=iOS,id=$device" -parallel-testing-enabled NO
fi
