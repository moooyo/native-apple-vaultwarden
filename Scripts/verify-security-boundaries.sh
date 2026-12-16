#!/usr/bin/env bash
set -euo pipefail

# OpenVault V9 Security Boundary Guard.
#
# Verifies static repository invariants:
# - Zero temporary sandbox exceptions and zero `disable-library-validation` across all targets.
# - macOS host (`OpenVault.app`): Hardened Runtime, unsandboxed for `~/.openvault/agent.sock`,
#   holding strictly App Group + Data Protection Keychain sharing entitlements.
# - macOS AutoFill (`OpenVaultAutoFill.appex`): App Sandbox enabled, `network.client = true`
#   for direct Vaultwarden REST commits, `network.server` forbidden.
# - Strictly 1 approved external SwiftPM dependency (`GRDB.swift` only — zero `swift-syntax`, zero `SQLCipher`).
# - Strictly zero-I/O `VaultBase` module.
# - Zero plaintext OAuth/biometric secrets persisted in GRDB SQLite storage.
# - AutoFill extension never links or imports `VaultSSHAgent`.
# Optionally inspects a built macOS `.app` bundle's live signed entitlements via `codesign`.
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
      sed -n '3,19p' "$0"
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
import json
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


# 1. Zero temporary sandbox exceptions and zero disable-library-validation across all targets.
for ent_path in sorted((repo / "Config/Entitlements").glob("*.entitlements")):
    data = load_plist(ent_path)
    for key in data.keys():
        if key.startswith("com.apple.security.temporary-exception."):
            fail(f"{ent_path.relative_to(repo)}: forbidden temporary sandbox exception '{key}'")
        if key == "com.apple.security.cs.disable-library-validation":
            fail(f"{ent_path.relative_to(repo)}: forbidden entitlement '{key}'")

# 2. macOS host entitlements: Hardened Runtime personal direct-distribution with strict allowlist.
allowed_mac_host_entitlements = {
    "com.apple.security.application-groups",
    "keychain-access-groups",
}
mac_ent_rel = "Config/Entitlements/OpenVault-macOS.entitlements"
mac_ent = load_plist(repo / mac_ent_rel)
extra_mac = sorted(set(mac_ent.keys()) - allowed_mac_host_entitlements)
missing_mac = sorted(allowed_mac_host_entitlements - set(mac_ent.keys()))
if extra_mac:
    fail(f"{mac_ent_rel}: unexpected entitlement(s): {', '.join(extra_mac)}")
if missing_mac:
    fail(f"{mac_ent_rel}: missing required entitlement(s): {', '.join(missing_mac)}")

# 3. AutoFill extension entitlements:
#    - macOS `.appex` MUST be sandboxed (`app-sandbox == true`) with `network.client == true`
#      and MUST NOT listen as a server (`network.server`).
#    - iOS `.appex` MUST NOT hold `network.server`.
mac_af_rel = "Config/Entitlements/OpenVaultAutoFill-macOS.entitlements"
mac_af = load_plist(repo / mac_af_rel)
if mac_af.get("com.apple.security.app-sandbox") is not True:
    fail(f"{mac_af_rel}: macOS AutoFill extension must enable com.apple.security.app-sandbox")
if mac_af.get("com.apple.security.network.client") is not True:
    fail(f"{mac_af_rel}: V9 macOS AutoFill extension requires com.apple.security.network.client = true")
if "com.apple.security.network.server" in mac_af:
    fail(f"{mac_af_rel}: AutoFill extension must not hold com.apple.security.network.server")

ios_af_rel = "Config/Entitlements/OpenVaultAutoFill-iOS.entitlements"
ios_af = load_plist(repo / ios_af_rel)
if "com.apple.security.network.server" in ios_af:
    fail(f"{ios_af_rel}: AutoFill extension must not hold com.apple.security.network.server")

# 4. Host macOS & iOS Info.plists must declare shared App Group & Keychain keys and zero legacy XPC/BGTask keys.
for rel in ("App/macOS/App/Info-macOS.plist", "App/iOS/App/Info-iOS.plist"):
    info = load_plist(repo / rel)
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
        "BGTaskSchedulerPermittedIdentifiers",
    ):
        if obsolete_key in info:
            fail(f"{rel}: obsolete key '{obsolete_key}' must be removed")

# 5. Approved SwiftPM external dependency allowlist: strictly `grdb.swift` (zero swift-syntax, zero SQLCipher).
package_swift = (repo / "Package.swift").read_text(encoding="utf-8")
package_resolved_path = repo / "Package.resolved"
if "swift-syntax" in package_swift.lower() or "swiftsyntax" in package_swift.lower():
    fail("Package.swift: must not depend on swift-syntax")
if "sqlcipher" in package_swift.lower():
    fail("Package.swift: must not depend on SQLCipher")

if package_resolved_path.exists():
    resolved_json = json.loads(package_resolved_path.read_text(encoding="utf-8"))
    allowed_pins = {"grdb.swift"}
    for pin in resolved_json.get("pins", []):
        identity = str(pin.get("identity", "")).lower()
        if identity not in allowed_pins:
            fail(f"Package.resolved: unapproved external SwiftPM dependency '{identity}' (allowlist: {sorted(allowed_pins)})")

# 6. VaultBase must remain strictly zero-I/O.
vault_base_dir = repo / "Sources/VaultBase"
if not vault_base_dir.is_dir():
    fail("Sources/VaultBase: missing VaultBase module directory")
else:
    for swift_file in sorted(vault_base_dir.rglob("*.swift")):
        text = swift_file.read_text(encoding="utf-8")
        for forbidden_io in ("Bundle.main", "UserDefaults", "FileHandle", "URLSession"):
            if forbidden_io in text:
                fail(f"{swift_file.relative_to(repo)}: VaultBase must remain strictly zero-I/O (found '{forbidden_io}')")

# 7. GRDB SQLite storage models must never persist refresh tokens, remembered-device tokens, or biometric envelopes.
for storage_rel in ("Sources/VaultCore/Storage/StorageModels.swift", "Sources/VaultCore/Storage/VaultDatabase.swift"):
    storage_path = repo / storage_rel
    if not storage_path.exists():
        fail(f"{storage_rel}: missing GRDB storage source")
    else:
        store_text = storage_path.read_text(encoding="utf-8")
        code_only = "\n".join(line for line in store_text.splitlines() if not line.lstrip().startswith("//"))
        for forbidden_field in ("refreshToken", "rememberedDevice", "biometricEnvelope"):
            if re.search(rf"\b{forbidden_field}\b", code_only):
                fail(f"{storage_rel}: must not persist '{forbidden_field}' in SQLite storage")

# 8. AutoFill extension must never link or import VaultSSHAgent.
project_spec = (repo / "project.yml").read_text(encoding="utf-8")
af_match = re.search(r"  AutoFillExtensionBase:\n(.*?)(?=\ntargets:|\n  [A-Za-z0-9_-]+:|\Z)", project_spec, re.S)
if not af_match:
    fail("project.yml: unable to locate AutoFillExtensionBase template")
else:
    af_block = af_match.group(1)
    for forbidden in ("VaultSSHAgent", "SQLCipher"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", af_block):
            fail(f"project.yml: AutoFillExtensionBase must not depend on '{forbidden}'")

for swift_file in sorted((repo / "App/AutoFill").rglob("*.swift")):
    text = swift_file.read_text(encoding="utf-8")
    if re.search(r"^\s*(?:@testable\s+)?import\s+VaultSSHAgent\b", text, re.M):
        fail(f"{swift_file.relative_to(repo)}: AutoFill extension must not import VaultSSHAgent")

# 9. Optional live signed `.app` bundle entitlement & packaging verification.
if app_bundle is not None:
    if not app_bundle.exists():
        fail(f"--app bundle does not exist: {app_bundle}")
    else:
        for forbidden_subpath in (
            "Contents/Helpers/OpenVaultCore.app",
            "Contents/Helpers/OpenVaultSSHAgent.app",
            "Contents/Library/LaunchAgents/dev.moooyo.openvault.ssh-agent.plist",
            "Contents/XPCServices/OpenVaultCore.xpc",
            "Contents/MacOS/OpenVaultSSHBridge",
        ):
            if (app_bundle / forbidden_subpath).exists():
                fail(f"{app_bundle}: obsolete helper artifact '{forbidden_subpath}' must not exist")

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
                if live_af_ent.get("com.apple.security.app-sandbox") is not True:
                    fail(f"{autofill_bundle}: live signed AutoFill must enable com.apple.security.app-sandbox")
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
