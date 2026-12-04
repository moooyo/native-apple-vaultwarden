#!/bin/bash
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    printf '%s\n' 'Usage: package-macos.sh [--self-signed [--signing-dir DIR]] [--output-dir DIR]' \
        'Build and verify an arm64 OpenVault Release ZIP from the current commit without installing it.' \
        'Defaults: ad hoc signing, build/releases, and ~/Library/Application Support/OpenVault Signing.'
}

fail() {
    printf 'package-macos: %s\n' "$*" >&2
    exit 1
}

mode=adhoc
signing_dir=
output_dir=
while (( $# )); do
    case "$1" in
        --self-signed) mode=self-signed ;;
        --signing-dir|--output-dir)
            (( $# >= 2 )) && [[ -n "$2" && "$2" != --* ]] || fail "Missing directory for $1."
            if [[ "$1" == --signing-dir ]]; then signing_dir=$2; else output_dir=$2; fi
            shift
            ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown argument: $1. See --help." ;;
    esac
    shift
done
[[ "$mode" == self-signed || -z "$signing_dir" ]] || fail '--signing-dir requires --self-signed.'
[[ "$(/usr/bin/uname -s)" == Darwin ]] || fail 'This command requires macOS and full Xcode.'
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
# This Xcode override takes precedence over the committed signing and build settings.
unset XCODE_XCCONFIG_FILE
command -v xcodegen >/dev/null || fail 'Install XcodeGen and put xcodegen on PATH.'

app_id=dev.moooyo.tessera.local
helper_id=dev.moooyo.tessera.relaunch-helper
app_requirement=
helper_requirement=
if [[ "$mode" == self-signed ]]; then
    signing_dir=${signing_dir:-"$HOME/Library/Application Support/OpenVault Signing"}
    signing_dir=$(CDPATH= cd -P -- "$signing_dir" && pwd -P) ||
        fail 'The signing directory does not exist or is not accessible.'
    source_keychain="$signing_dir/OpenVault Local Signing.keychain"
    pin_file="$signing_dir/Production Designated Requirement.txt"
    [[ -f "$source_keychain" && -r "$source_keychain" && -f "$pin_file" && -r "$pin_file" ]] ||
        fail "The existing signing keychain and production designated requirement are required in $signing_dir."
    # Normalize syntax without dropping predicates or changing the saved requirement's order.
    saved_requirement=$(<"$pin_file")
    saved_requirement=$(/usr/bin/csreq -r "=$saved_requirement" -t) ||
        fail 'Could not parse the saved production designated requirement.'
    leaf_pattern='certificate leaf = H"([0-9a-f]{40})"'
    identifier_clause="identifier \"$app_id\""
    if [[ "$saved_requirement" =~ ^"designated => $identifier_clause and "$leaf_pattern$ ]]; then
        certificate=${BASH_REMATCH[1]}
    elif [[ "$saved_requirement" =~ ^"designated => "$leaf_pattern" and $identifier_clause"$ ]]; then
        certificate=${BASH_REMATCH[1]}
    else
        fail 'The saved production designated requirement must pin only the OpenVault bundle ID and its signing certificate.'
    fi
    identities=$(/usr/bin/security find-identity -p codesigning "$source_keychain") ||
        fail 'Could not inspect the dedicated signing keychain.'
    /usr/bin/grep -Eiq "^[[:space:]]*[0-9]+\) $certificate " <<< "$identities" ||
        fail 'The dedicated signing keychain does not contain the pinned signing identity.'
    app_requirement=${saved_requirement#'designated => '}
    helper_requirement="identifier \"$helper_id\" and certificate leaf = H\"$certificate\""
    [[ -t 0 ]] || fail 'Run --self-signed in a terminal to unlock the dedicated signing keychain.'
fi

# Bind the release to the script's checkout, not a caller's Git index or repository overrides.
local_git_vars=$(git rev-parse --local-env-vars)
while IFS= read -r name; do unset "$name"; done <<< "$local_git_vars"
repo=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
status=$(git --no-replace-objects -C "$repo" status --porcelain --untracked-files=no)
[[ -z "$status" ]] || fail 'Commit or set aside tracked changes before packaging a release.'
revision=$(git --no-replace-objects -C "$repo" rev-parse --verify 'HEAD^{commit}')
short_revision=$(git -C "$repo" rev-parse --short "$revision")
objects=$(git -C "$repo" rev-parse --path-format=absolute --git-path objects)
object_format=$(git -C "$repo" rev-parse --show-object-format)
archive="OpenVault-$short_revision-macOS-arm64-$mode.zip"
output_dir=${output_dir:-"$repo/build/releases"}
mkdir -p -- "$output_dir"
output_dir=$(CDPATH= cd -P -- "$output_dir" && pwd -P)
[[ ! -e "$output_dir/$archive" && ! -L "$output_dir/$archive" ]] ||
    fail "Refusing to overwrite $output_dir/$archive. Choose another --output-dir."

# This directory is allocated by macOS for the current user, not chosen via TMPDIR.
temp_root=$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)
[[ -n "$temp_root" && -d "$temp_root" ]] || fail 'Could not locate the macOS per-user temporary directory.'
work=
output_stage=
output_probe=
signing_keychain=
unlock_terminal_state=
setting_up=1
cancel_status=0
cleanup() {
    trap '' HUP INT TERM PIPE
    if [[ -n "$signing_keychain" ]]; then
        # Signing steps are the only background jobs. Stop ours before locking the temporary keychain.
        kill -KILL %+ 2>/dev/null || true
        wait %+ 2>/dev/null || true
        if [[ -n "$unlock_terminal_state" ]]; then
            /bin/stty "$unlock_terminal_state" < /dev/tty || true
        fi
        /usr/bin/security lock-keychain "$signing_keychain" >/dev/null 2>&1 || true
    fi
    if [[ -n "$output_probe" && ! -L "$output_probe" &&
          "$output_probe" -ef "$output_stage/${output_probe##*/}" ]]; then
        /bin/rm -f -- "$output_probe" || true
    fi
    if [[ -n "$output_stage" ]]; then /bin/rm -rf -- "$output_stage" || true; fi
    if [[ -n "$work" ]]; then /bin/rm -rf -- "$work" || true; fi
}
cancel() {
    if (( setting_up )); then cancel_status=$1; else exit "$1"; fi
}
make_stage() {
    # Let mktemp return its path before cancellation, including on a process-group signal.
    trap '' HUP INT TERM PIPE
    exec /usr/bin/mktemp -d "$1"
}
trap cleanup EXIT
trap 'cancel 129' HUP
trap 'cancel 130' INT
trap 'cancel 143' TERM
trap 'cancel 141' PIPE

work=$(make_stage "${temp_root%/}/openvault-release.XXXXXX")
(( cancel_status == 0 )) || exit "$cancel_status"
output_stage=$(make_stage "$output_dir/.openvault-release.XXXXXX")
(( cancel_status == 0 )) || exit "$cancel_status"

# Exercise the exact publication operation, including permission to add a file to the destination.
probe_name="${output_stage##*/}.probe"
: > "$output_stage/$probe_name"
# Record the probe before creating it. Cleanup only unlinks it if it is our hard link.
output_probe="$output_dir/$probe_name"
/bin/ln -h "$output_stage/$probe_name" "$output_dir/" ||
    fail 'The output directory must allow creating hard links. Choose another --output-dir.'
/bin/rm -- "$output_probe"
output_probe=
setting_up=0
(( cancel_status == 0 )) || exit "$cancel_status"

source_dir="$work/source"
project="$source_dir/Tessera.xcodeproj"
mkdir "$source_dir"
# Archive the selected commit without the checkout's private attributes or replacement refs.
archive_repo="$work/archive.git"
git init --quiet --bare --template= --object-format="$object_format" "$archive_repo"
GIT_OBJECT_DIRECTORY="$objects" GIT_ATTR_NOSYSTEM=1 GIT_ATTR_SOURCE="$revision" \
    git --no-replace-objects --git-dir="$archive_repo" -c core.attributesFile=/dev/null \
    archive --format=tar "$revision" | /usr/bin/tar -xf - -C "$source_dir"
printf 'Building OpenVault Release (%s, arm64, %s)...\n' "$short_revision" "$mode"
xcodegen generate --spec "$source_dir/project.yml"
resolved="$project/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
mkdir -p "$(dirname "$resolved")"
/bin/cp "$source_dir/Package.resolved" "$resolved"
/usr/bin/xcodebuild -project "$project" -scheme OpenVault -configuration Release \
    -destination 'platform=macOS,arch=arm64' -derivedDataPath "$work/build" \
    -clonedSourcePackagesDirPath "$work/packages" -onlyUsePackageVersionsFromResolvedFile -quiet ARCHS=arm64 build

app="$work/build/Build/Products/Release/OpenVault.app"
helper="$app/Contents/Helpers/OpenVaultRelaunchHelper"
app_entitlements="$source_dir/App/macOS/Local/OpenVault.entitlements"
helper_entitlements="$source_dir/App/macOS/RelaunchHelper/OpenVaultRelaunchHelper.entitlements"
constraint="$source_dir/App/macOS/Local/Libraries.coderequirement"
[[ -d "$app" && -x "$helper" ]] || fail 'The production app or its relaunch helper was not built.'

run_signing_step() {
    # Bash can handle cancellation during wait. Keep terminal input for the unlock prompt.
    "$@" <&0 &
    wait "$!"
}

if [[ "$mode" == self-signed ]]; then
    # Unlock only a private staging copy, so the original keychain and settings are untouched.
    signing_keychain="$work/Signing.keychain"
    /bin/cp -- "$source_keychain" "$signing_keychain"
    printf 'Unlock the dedicated signing keychain (not your login Keychain or vault).\n'
    # The password prompt disables echo; restore the terminal even if the prompt is killed.
    unlock_terminal_state=$(/bin/stty -g < /dev/tty) || fail 'Could not read the signing terminal settings.'
    run_signing_step /usr/bin/security unlock-keychain "$signing_keychain" || fail 'Could not unlock the signing keychain.'
    unlock_terminal_state=
    sign=(/usr/bin/codesign --force --keychain "$signing_keychain" --sign "$certificate" --options runtime --timestamp=none)
    run_signing_step "${sign[@]}" --identifier "$helper_id" --requirements "=designated => $helper_requirement" \
        --entitlements "$helper_entitlements" "$helper"
    run_signing_step "${sign[@]}" --identifier "$app_id" --requirements "=designated => $app_requirement" \
        --entitlements "$app_entitlements" --enforce-constraint-validity --library-constraint "$constraint" "$app"
    /usr/bin/security lock-keychain "$signing_keychain"
    /bin/rm -- "$signing_keychain"
    signing_keychain=
fi

verify_code() {
    local code=$1 identifier=$2 entitlements=$3 requirement=$4 details
    details=$(/usr/bin/codesign --display -vvvv -r- "$code" 2>&1) || fail "Could not inspect $code."
    /usr/bin/grep -Eq '^CodeDirectory .*flags=0x[[:xdigit:]]+\([^)]*runtime[,)]' <<< "$details" ||
        fail "Hardened Runtime is missing from $code."
    if [[ "$mode" == self-signed ]]; then
        /usr/bin/codesign --verify --strict -R "=$requirement" "$code"
        /usr/bin/grep -Fxq "designated => $requirement" <<< "$details" ||
            fail "The designated requirement changed for $code."
    else
        /usr/bin/grep -Fxq "Identifier=$identifier" <<< "$details" || fail "Unexpected signing identifier for $code."
        /usr/bin/grep -Fxq 'Signature=adhoc' <<< "$details" || fail "Expected an ad hoc signature for $code."
    fi
    if [[ "$identifier" == "$app_id" ]]; then
        /usr/bin/grep -Fq 'Has Library Load Constraints' <<< "$details" || fail 'The library load constraint is missing.'
    fi
    /usr/bin/plutil -convert json -r -o "$work/expected-entitlements.json" "$entitlements"
    /usr/bin/codesign --display --xml --entitlements - "$code" 2>/dev/null |
        /usr/bin/plutil -convert json -r -o "$work/actual-entitlements.json" -
    /usr/bin/cmp -s "$work/expected-entitlements.json" "$work/actual-entitlements.json" ||
        fail "The release entitlements changed for $code."
}

printf 'Verifying the packaged app, helper and SQLCipher signatures...\n'
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app" "$output_stage/$archive"
mkdir "$work/unpacked"
/usr/bin/ditto -x -k "$output_stage/$archive" "$work/unpacked"
app="$work/unpacked/OpenVault.app"
helper="$app/Contents/Helpers/OpenVaultRelaunchHelper"
[[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")" == "$app_id" ]] ||
    fail 'Unexpected app bundle identifier.'
for executable in "$app/Contents/MacOS/OpenVault" "$helper"; do
    [[ "$(/usr/bin/lipo -archs "$executable")" == arm64 ]] || fail "Expected arm64 code at $executable."
done
/usr/bin/codesign --verify --deep --strict "$app"
verify_code "$app" "$app_id" "$app_entitlements" "$app_requirement"
verify_code "$helper" "$helper_id" "$helper_entitlements" "$helper_requirement"
/usr/bin/codesign --verify --strict \
    -R '=anchor apple generic and identifier "net.zetetic.SQLCipher" and certificate leaf[subject.OU] = "PD7G6HRMGV"' \
    "$app/Contents/Frameworks/SQLCipher.framework"

# Link into the directory so even a concurrent run cannot overwrite the destination.
/bin/ln -h "$output_stage/$archive" "$output_dir/" || fail 'Could not save the verified ZIP without overwriting an existing file.'
printf 'Verified ZIP: %s/%s\n' "$output_dir" "$archive"
