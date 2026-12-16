#!/usr/bin/env bash
set -euo pipefail

# OpenVault Security & App Store Compliance Guard.
#
# Verifies static repository invariants (zero temporary sandbox exceptions, zero-SQLite /
# zero-network AutoFill extensions, private vs shared Keychain separation, zero swift-syntax
# macro runtime dependencies, and file-store secret hygiene), and optionally inspects a built
# macOS `.app` bundle's live signed entitlements via `codesign`.
#
# Usage:
#   ./Scripts/verify-security-boundaries.sh
#   ./Scripts/verify-security-boundaries.sh --app /path/to/OpenVault.app

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_BUNDLE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)
      APP_BUNDLE="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '3,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

python3 -I - "$REPO_ROOT" "$APP_BUNDLE" <<'PY'
from __future__ import annotations
import pathlib
import plistlib
import re
import subprocess
import sys

repo = pathlib.Path(sys.argv[1])
app_bundle = pathlib.Path(sys.argv[2]) if sys.argv[2] else None
failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)


def load_plist(path: pathlib.Path) -> dict:
    with path.open("rb") as f:
        return plistlib.load(f)


# 1. Zero App Sandbox temporary exceptions across ALL entitlement files (Mac App Store compliant).
for ent_path in sorted((repo / "Config/Entitlements").glob("*.entitlements")):
    data = load_plist(ent_path)
    for key in data.keys():
        if key.startswith("com.apple.security.temporary-exception."):
            fail(f"{ent_path.relative_to(repo)}: forbidden temporary sandbox exception '{key}'")
        if key == "com.apple.security.cs.disable-library-validation":
            fail(f"{ent_path.relative_to(repo)}: forbidden entitlement '{key}'")

# 2. macOS host & standalone SSH agent entitlements: personal direct-distribution
#    keeping App Group + Data Protection Keychain sharing without temporary exceptions.
allowed_mac_host_entitlements = {
    "com.apple.security.application-groups",
    "keychain-access-groups",
}
for rel in (
    "Config/Entitlements/OpenVault-macOS.entitlements",
    "Config/Entitlements/OpenVaultSSHAgent-macOS.entitlements",
):
    mac_ent_path = repo / rel
    mac_ent = load_plist(mac_ent_path)
    extra_mac = sorted(set(mac_ent.keys()) - allowed_mac_host_entitlements)
    missing_mac = sorted(allowed_mac_host_entitlements - set(mac_ent.keys()))
    if extra_mac:
        fail(f"{rel}: unexpected entitlement(s): {', '.join(extra_mac)}")
    if missing_mac:
        fail(f"{rel}: missing required entitlement(s): {', '.join(missing_mac)}")

# 3. Hybrid AutoFill extensions must NEVER listen as a server (outbound client allowed on macOS for direct Vaultwarden upload).
for rel in [
    "Config/Entitlements/OpenVaultAutoFill-macOS.entitlements",
    "Config/Entitlements/OpenVaultAutoFill-iOS.entitlements",
]:
    data = load_plist(repo / rel)
    if "com.apple.security.network.server" in data:
        fail(f"{rel}: AutoFill extension must not hold 'com.apple.security.network.server'")

# 4. Host macOS & iOS Info.plists must declare process-private Keychain access group & zero legacy XPC keys.
for rel in [
    "App/macOS/App/Info-macOS.plist",
    "App/iOS/App/Info-iOS.plist",
]:
    info = load_plist(repo / rel)
    expected = "$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)"
    if info.get("OpenVaultPrivateKeychainAccessGroup") != expected:
        fail(f"{rel}: OpenVaultPrivateKeychainAccessGroup must equal '{expected}'")
    if not info.get("OpenVaultAppGroupID"):
        fail(f"{rel}: missing OpenVaultAppGroupID")
    if not info.get("OpenVaultKeychainAccessGroup"):
        fail(f"{rel}: missing OpenVaultKeychainAccessGroup")
    for obsolete_key in (
        "OpenVaultXPCServiceName",
        "OpenVaultCoreUIMachService",
        "OpenVaultCoreSSHMachService",
        "OpenVaultCoreLaunchAgentPlist",
        "OpenVaultSSHBridgeLaunchAgentPlist",
    ):
        if obsolete_key in info:
            fail(f"{rel}: obsolete XPC/LaunchAgent key '{obsolete_key}' must be removed")

# 5. Zero third-party SwiftPM dependencies (no swift-syntax, no SQLCipher) and strict zero-I/O VaultPrimitives.
project_spec = (repo / "project.yml").read_text(encoding="utf-8")
package_swift = (repo / "Package.swift").read_text(encoding="utf-8")
package_resolved_path = repo / "Package.resolved"
package_resolved = package_resolved_path.read_text(encoding="utf-8") if package_resolved_path.exists() else ""
if "swift-syntax" in package_swift.lower() or "swiftsyntax" in package_swift.lower():
    fail("Package.swift: must not depend on swift-syntax")
if "swift-syntax" in package_resolved.lower() or "swiftsyntax" in package_resolved.lower():
    fail("Package.resolved: must not pin swift-syntax")
if "sqlcipher" in package_swift.lower():
    fail("Package.swift: must not depend on SQLCipher")

for swift_file in sorted((repo / "Sources/VaultPrimitives").rglob("*.swift")):
    text = swift_file.read_text(encoding="utf-8")
    for forbidden_io in ("Bundle.main", "UserDefaults", "FileHandle"):
        if forbidden_io in text:
            fail(f"{swift_file.relative_to(repo)}: VaultPrimitives must remain strictly zero-I/O (found '{forbidden_io}')")

# 6. VaultStorage models must never persist refresh tokens, remembered-device tokens, or biometric envelopes.
for storage_rel in ("Sources/VaultStorage/StorageModels.swift", "Sources/VaultStorage/VaultSQLiteStore.swift"):
    storage_path = repo / storage_rel
    if not storage_path.exists():
        fail(f"{storage_rel}: missing SQLite storage source")
    else:
        store_text = storage_path.read_text(encoding="utf-8")
        code_only = "\n".join(line for line in store_text.splitlines() if not line.lstrip().startswith("//"))
        for forbidden_field in ("refreshToken", "rememberedDevice", "biometricEnvelope", "GeneratorHistoryItem"):
            if re.search(rf"\b{forbidden_field}\b", code_only):
                fail(f"{storage_rel}: must not persist '{forbidden_field}' in SQLite storage")

# 7. Least-Privilege AutoFill & Zero-Dependency DesignSystem invariants:
#    - VaultAutoFillEngine must never depend on VaultCore or SQLCipher, and must not house host-only secrets/crypto.
#    - AutoFillExtensionBase must never link VaultCore, SQLCipher, or VaultUI.
#    - VaultDesignSystem must remain zero-dependency.
vr_match = re.search(r'\.target\(\s*name:\s*"VaultAutoFillEngine".*?\n        \),', package_swift, re.S)
if not vr_match:
    fail("Package.swift: unable to locate VaultAutoFillEngine target")
else:
    vr_block = vr_match.group(0)
    for forbidden in ("VaultCore", "SQLCipher"):
        if forbidden in vr_block:
            fail(f"Package.swift: VaultAutoFillEngine must not depend on '{forbidden}'")

for forbidden_host_file in (
    "Sources/VaultAutoFillEngine/SecurityBridge/DatabaseKeyProvider.swift",
    "Sources/VaultAutoFillEngine/SecurityBridge/SessionTokenStore.swift",
    "Sources/VaultAutoFillEngine/Keyring/VaultKeyring+SendsAndAttachments.swift",
    "Sources/VaultAutoFillEngine/SecurityBridge/AutoFillSnapshotStore.swift",
    "Sources/VaultAutoFillEngine/SecurityBridge/AutoFillEventInbox.swift",
    "Sources/VaultAutoFillEngine/SecurityBridge/AutoFillAccessState.swift",
):
    if (repo / forbidden_host_file).exists():
        fail(f"{forbidden_host_file}: removed or host-only file must not exist in VaultAutoFillEngine")

intents_file = repo / "Sources/VaultUI/Intents/OpenVaultAppIntents.swift"
if intents_file.exists():
    intents_code = "\n".join(
        line for line in intents_file.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("//")
    )
    for forbidden_secret_prop in ("var password", "var totp", "var privateKey", "var cardNumber", "var cvv"):
        if forbidden_secret_prop in intents_code:
            fail(f"Sources/VaultUI/Intents/OpenVaultAppIntents.swift: Spotlight/AppIntents entity must never expose '{forbidden_secret_prop}'")

vds_match = re.search(r'\.target\(\s*name:\s*"VaultDesignSystem".*?\n        \),', package_swift, re.S)
if not vds_match:
    fail("Package.swift: unable to locate VaultDesignSystem target")
else:
    vds_block = vds_match.group(0)
    for forbidden in ("VaultCore", "VaultPrimitives", "VaultAutoFillEngine", "SQLCipher"):
        if forbidden in vds_block:
            fail(f"Package.swift: VaultDesignSystem must remain zero-dependency (found '{forbidden}')")

af_match = re.search(r"  AutoFillExtensionBase:\n(.*?)(?=\ntargets:|\n  [A-Za-z0-9_-]+:|\Z)", project_spec, re.S)
if not af_match:
    fail("project.yml: unable to locate AutoFillExtensionBase template")
else:
    af_block = af_match.group(1)
    for forbidden in ("VaultCore", "VaultSSHAgent", "SQLCipher", "VaultUI"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", af_block):
            fail(f"project.yml: AutoFillExtensionBase must not depend on '{forbidden}'")

# 8. AutoFill extension source files must never import VaultCore, VaultSSHAgent, or VaultUI.
for swift_file in sorted((repo / "App/AutoFill").rglob("*.swift")):
    text = swift_file.read_text(encoding="utf-8")
    for forbidden in ("VaultCore", "VaultSSHAgent", "VaultUI"):
        if re.search(rf"^\s*(?:@testable\s+)?import\s+{forbidden}\b", text, re.M):
            fail(f"{swift_file.relative_to(repo)}: AutoFill extension must not import {forbidden}")

# 9. Optional live signed `.app` bundle entitlement & packaging verification.
if app_bundle is not None:
    if not app_bundle.exists():
        fail(f"--app bundle does not exist: {app_bundle}")
    else:
        for forbidden_subpath in (
            "Contents/Helpers/OpenVaultCore.app",
            "Contents/XPCServices/OpenVaultCore.xpc",
            "Contents/MacOS/OpenVaultSSHBridge",
        ):
            if (app_bundle / forbidden_subpath).exists():
                fail(f"{app_bundle}: obsolete v3 artifact '{forbidden_subpath}' must not exist")

        ssh_helper = app_bundle / "Contents/Helpers/OpenVaultSSHAgent.app"
        if not ssh_helper.is_dir():
            fail(f"{app_bundle}: missing standalone SSH agent helper Contents/Helpers/OpenVaultSSHAgent.app")
        ssh_plist = app_bundle / "Contents/Library/LaunchAgents/dev.moooyo.openvault.ssh-agent.plist"
        if not ssh_plist.is_file():
            fail(f"{app_bundle}: missing SMAppService plist Contents/Library/LaunchAgents/dev.moooyo.openvault.ssh-agent.plist")

        def extract_live_entitlements(target_path: pathlib.Path) -> dict | None:
            proc = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", str(target_path)],
                capture_output=True,
                text=False,
            )
            if proc.returncode != 0:
                fail(f"codesign entitlement extraction failed for {target_path}: {proc.stderr.decode(errors='replace').strip()}")
                return None
            raw_xml = proc.stdout
            xml_start = raw_xml.find(b"<?xml")
            if xml_start < 0:
                fail(f"{target_path}: missing XML entitlements payload")
                return None
            return plistlib.loads(raw_xml[xml_start:])

        live_app_ent = extract_live_entitlements(app_bundle)
        if live_app_ent is not None:
            for key in live_app_ent.keys():
                if key.startswith("com.apple.security.temporary-exception."):
                    fail(f"{app_bundle}: live signed bundle carries forbidden temporary exception '{key}'")
                if key == "com.apple.security.cs.disable-library-validation":
                    fail(f"{app_bundle}: live signed bundle carries forbidden entitlement '{key}'")

        autofill_bundle = app_bundle / "Contents/PlugIns/OpenVaultAutoFill.appex"
        if not autofill_bundle.is_dir():
            fail(f"{app_bundle}: missing embedded Contents/PlugIns/OpenVaultAutoFill.appex")
        else:
            live_af_ent = extract_live_entitlements(autofill_bundle)
            if live_af_ent is not None:
                for key in live_af_ent.keys():
                    if key.startswith("com.apple.security.temporary-exception."):
                        fail(f"{autofill_bundle}: live signed AutoFill carries forbidden temporary exception '{key}'")
                    if key == "com.apple.security.network.server":
                        fail(f"{autofill_bundle}: live signed AutoFill must not hold '{key}'")

if failures:
    print("Security boundary verification FAILED:", file=sys.stderr)
    for item in failures:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

print("Security boundary verification PASSED.")
PY
