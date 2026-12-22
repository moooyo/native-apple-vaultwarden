#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: Scripts/test-simulator.sh [device-type-identifier] [runtime-identifier]' \
    'Runs the edit and Trash/Undo UI workflow on a new, disposable iOS simulator.' \
    'Set OPENVAULT_SIM_LANDSCAPE=1 and select an iPad device type for landscape.' \
    'Set OPENVAULT_SIM_NARROW_WINDOW=1 and select an iPad device type for a native narrow window.' \
    'Set OPENVAULT_SIM_RESULT to a new .xcresult path to keep the result and screenshots.'
}

case "${1:-}" in -h|--help) usage; exit 0 ;; esac
if [[ $# -gt 2 ]]; then usage >&2; exit 2; fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset XCODE_XCCONFIG_FILE
command -v xcodegen >/dev/null
command -v jq >/dev/null

if [[ -n "${OPENVAULT_SIM_RESULT:-}" && -e "$OPENVAULT_SIM_RESULT" ]]; then
  printf 'OPENVAULT_SIM_RESULT already exists: %s\n' "$OPENVAULT_SIM_RESULT" >&2
  exit 2
fi

runtimes_json=""
if [[ -z "${2:-}" || -z "${1:-}" ]]; then
  runtimes_json="$(xcrun simctl list -j runtimes)"
fi

runtime="${2:-$(printf '%s' "$runtimes_json" | jq -r '
  [.runtimes[] | select(.isAvailable and (.identifier | test("^com\\.apple\\.CoreSimulator\\.SimRuntime\\.iOS-[0-9]+(-[0-9]+)*$")))]
  | sort_by(.version | split(".") | map(tonumber)) | last | .identifier // empty
')}"
if [[ -z "$runtime" ]]; then printf '%s\n' 'No iOS simulator runtime is installed.' >&2; exit 1; fi

device_type="${1:-$(printf '%s' "$runtimes_json" | jq -r --arg runtime "$runtime" '
  .runtimes[] | select(.identifier == $runtime)
  | [.supportedDeviceTypes[] | select(.productFamily == "iPhone")] | first | .identifier // empty
')}"
if [[ -z "$device_type" ]]; then printf '%s\n' 'No iPhone device type is available for this runtime.' >&2; exit 1; fi

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Versions/Current/Frameworks/LaunchServices.framework/Versions/Current/Support/lsregister"
mkdir -p "$ROOT/build"
touch "$ROOT/build/.metadata_never_index"

scratch="$(mktemp -d "${TMPDIR:-/tmp}/openvault-simulator.XXXXXX")"
device=""
cleanup() {
  if [[ -n "$device" ]]; then
    xcrun simctl shutdown "$device" 2>/dev/null || true
    if ! xcrun simctl delete "$device"; then printf 'Could not remove simulator %s\n' "$device" >&2; fi
  fi
  if [[ -d "$ROOT/build/SimulatorDerivedData/Build/Products" ]]; then
    while IFS= read -r stale_app; do
      [[ -n "$stale_app" ]] || continue
      "$LSREGISTER" -u "$stale_app" >/dev/null 2>&1 || true
      rm -rf "$stale_app"
    done < <(find "$ROOT/build/SimulatorDerivedData/Build/Products" -maxdepth 2 -name "*.app" 2>/dev/null)
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

result="${OPENVAULT_SIM_RESULT:-$scratch/Workflow.xcresult}"
sim_project_dir="$ROOT/build/SimulatorProject"
mkdir -p "$sim_project_dir"
# Keep the generated project's local package reference relative to the stable project directory.
for entry in Package.swift Package.resolved App Sources Tests; do
  ln -sfn "$ROOT/$entry" "$sim_project_dir/$entry"
done
xcodegen generate --use-cache --spec "$ROOT/Tests/Simulator/project.yml" --project-root "$sim_project_dir" --project "$sim_project_dir"
device="$(xcrun simctl create "OpenVault UI ${scratch##*.}" "$device_type" "$runtime")"
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
if [[ "${OPENVAULT_SIM_DARK:-0}" == "1" ]]; then
  xcrun simctl ui "$device" appearance dark
fi

TEST_RUNNER_OPENVAULT_SIM_LANDSCAPE="${OPENVAULT_SIM_LANDSCAPE:-0}" \
TEST_RUNNER_OPENVAULT_SIM_NARROW_WINDOW="${OPENVAULT_SIM_NARROW_WINDOW:-0}" \
TEST_RUNNER_OPENVAULT_SIM_LOCALE="${OPENVAULT_SIM_LOCALE:-en}" \
xcodebuild test \
  -project "$sim_project_dir/OpenVaultSimulator.xcodeproj" \
  -scheme VaultWorkflowUITests \
  -destination "platform=iOS Simulator,id=$device" \
  -parallel-testing-enabled NO \
  -derivedDataPath "$ROOT/build/SimulatorDerivedData" \
  -resultBundlePath "$result" \
  CODE_SIGNING_ALLOWED=NO
