#!/usr/bin/env bash
set -euo pipefail

# OpenVault Architecture v4 (Plan B) Security & App Store Compliance Guard.
#
# Verifies static repository invariants (zero temporary sandbox exceptions, zero-SQLCipher /
# zero-network AutoFill extensions, redacted VaultCoreServicing surface, zero swift-syntax
# macro runtime dependencies, and SQLCipher schema hygiene), and optionally inspects a built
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

# 2. macOS host app entitlements: strictly allowlisted App Store-safe sandbox permissions.
allowed_mac_host_entitlements = {
    "com.apple.security.app-sandbox",
    "com.apple.security.network.client",
    "com.apple.security.files.user-selected.read-write",
    "com.apple.security.files.bookmarks.app-scope",
    "com.apple.security.application-groups",
    "keychain-access-groups",
}
mac_ent_path = repo / "Config/Entitlements/OpenVault-macOS.entitlements"
mac_ent = load_plist(mac_ent_path)
extra_mac = sorted(set(mac_ent.keys()) - allowed_mac_host_entitlements)
missing_mac = sorted(allowed_mac_host_entitlements - set(mac_ent.keys()))
if extra_mac:
    fail(f"Config/Entitlements/OpenVault-macOS.entitlements: unexpected entitlement(s): {', '.join(extra_mac)}")
if missing_mac:
    fail(f"Config/Entitlements/OpenVault-macOS.entitlements: missing required entitlement(s): {', '.join(missing_mac)}")
if mac_ent.get("com.apple.security.app-sandbox") is not True:
    fail("Config/Entitlements/OpenVault-macOS.entitlements: com.apple.security.app-sandbox must be true")

# 3. AutoFill extensions must NEVER hold network entitlements.
for rel in [
    "Config/Entitlements/OpenVaultAutoFill-macOS.entitlements",
    "Config/Entitlements/OpenVaultAutoFill-iOS.entitlements",
]:
    data = load_plist(repo / rel)
    for net_key in ("com.apple.security.network.client", "com.apple.security.network.server"):
        if net_key in data:
            fail(f"{rel}: AutoFill extension must not hold '{net_key}'")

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

# 5. VaultCoreServicing API surface must remain redacted (never expose PlaintextCipher or PlaintextSend).
servicing_path = repo / "Sources/VaultCoreAPI/VaultCoreServicing.swift"
servicing_text = servicing_path.read_text(encoding="utf-8")
code_only = "\n".join(line for line in servicing_text.splitlines() if not line.lstrip().startswith("//"))
for forbidden_plaintext in ("PlaintextCipher", "PlaintextSend"):
    if re.search(rf"\b{forbidden_plaintext}\b", code_only):
        fail(f"Sources/VaultCoreAPI/VaultCoreServicing.swift: {forbidden_plaintext} must not appear in VaultCoreServicing signatures")

# 6. Zero legacy macOS out-of-process targets, LaunchAgents, or SwiftSyntax macro dependencies.
for obsolete_dir in (
    "App/macOS/CoreService",
    "App/macOS/SSHBridge",
    "Sources/VaultCoreAPIMacros",
):
    if (repo / obsolete_dir).exists():
        fail(f"{obsolete_dir}: obsolete v3 directory must be removed under Architecture v4")

project_spec = (repo / "Config/project.yml").read_text(encoding="utf-8")
for obsolete_target in ("OpenVaultCore", "OpenVaultSSHBridge"):
    if re.search(rf"^\s+{re.escape(obsolete_target)}:", project_spec, re.M):
        fail(f"Config/project.yml: obsolete target '{obsolete_target}' must not exist")

package_swift = (repo / "Package.swift").read_text(encoding="utf-8")
package_resolved = (repo / "Package.resolved").read_text(encoding="utf-8")
if "swift-syntax" in package_swift.lower() or "swiftsyntax" in package_swift.lower():
    fail("Package.swift: must not depend on swift-syntax")
if "swift-syntax" in package_resolved.lower() or "swiftsyntax" in package_resolved.lower():
    fail("Package.resolved: must not pin swift-syntax")

# 7. SQLCipher baseline DDL must not store refresh_token, remembered_device, biometric_envelope, or plaintext FTS5 tables.
schema_text = (repo / "Sources/VaultCore/Storage/SchemaMigrations.swift").read_text(encoding="utf-8")
baseline_match = re.search(r"private static func applyBaselineSchema\(.*?\n    \}", schema_text, re.S)
if not baseline_match:
    fail("Sources/VaultCore/Storage/SchemaMigrations.swift: unable to locate applyBaselineSchema")
else:
    baseline_body = baseline_match.group(0)
    for forbidden_col in ("refresh_token", "remembered_device", "biometric_envelope", "cipher_fts", "cipher_search_meta"):
        if forbidden_col in baseline_body:
            fail(f"Sources/VaultCore/Storage/SchemaMigrations.swift: applyBaselineSchema must not define '{forbidden_col}'")

# 8. Zero-SQLCipher & Least-Privilege AutoFill invariants:
#    - VaultAutoFillEngine must never depend on VaultCore or SQLCipher, and must not house host-only secrets/crypto.
#    - AutoFillExtensionBase must never link VaultCore, SQLCipher, VaultUI, or VaultCoreAPI.
#    - VaultDesignSystem must remain zero-dependency (no VaultCore, VaultCoreAPI, VaultPrimitives, VaultAutoFillEngine, SQLCipher).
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
):
    if (repo / forbidden_host_file).exists():
        fail(f"{forbidden_host_file}: host-only privileged file must live in VaultCore, not VaultAutoFillEngine")

for forbidden_boundary_file in (
    "Sources/VaultPrimitives/Protocol/CipherDetailModels.swift",
    "Sources/VaultPrimitives/Protocol/CipherEditModels.swift",
    "Sources/VaultPrimitives/Protocol/SyncOutcome.swift",
    "Sources/VaultPrimitives/Protocol/TransferModels.swift",
):
    if (repo / forbidden_boundary_file).exists():
        fail(f"{forbidden_boundary_file}: host/UI boundary model must live in VaultCoreAPI, not VaultPrimitives")

vds_match = re.search(r'\.target\(\s*name:\s*"VaultDesignSystem".*?\n        \),', package_swift, re.S)
if not vds_match:
    fail("Package.swift: unable to locate VaultDesignSystem target")
else:
    vds_block = vds_match.group(0)
    for forbidden in ("VaultCore", "VaultCoreAPI", "VaultPrimitives", "VaultAutoFillEngine", "SQLCipher"):
        if forbidden in vds_block:
            fail(f"Package.swift: VaultDesignSystem must remain zero-dependency (found '{forbidden}')")

af_match = re.search(r"  AutoFillExtensionBase:\n(.*?)(?=\ntargets:|\n  [A-Za-z0-9_-]+:|\Z)", project_spec, re.S)
if not af_match:
    fail("Config/project.yml: unable to locate AutoFillExtensionBase template")
else:
    af_block = af_match.group(1)
    for forbidden in ("VaultCore", "SQLCipher", "VaultUI", "VaultCoreAPI"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", af_block):
            fail(f"Config/project.yml: AutoFillExtensionBase must not depend on '{forbidden}'")

# 9. Thin UI Shell invariant: non-composition-root UI views & bridges must depend ONLY on VaultCoreAPI/VaultUI, never import VaultCore directly.
allowed_vaultcore_importers = {
    "App/iOS/App/IOSCompositionRoot.swift",
    "App/macOS/App/MacCompositionRoot.swift",
    "App/macOS/App/MacInProcessSSHPrompter.swift",
    "App/macOS/App/MacSSHApprovalPanel.swift",
}
for swift_file in sorted((repo / "App").rglob("*.swift")):
    rel_path = swift_file.relative_to(repo).as_posix()
    if rel_path in allowed_vaultcore_importers:
        continue
    text = swift_file.read_text(encoding="utf-8")
    if re.search(r"^\s*(?:@testable\s+)?import\s+VaultCore\b", text, re.M):
        fail(f"{rel_path}: UI shell file must not import VaultCore directly (depend on VaultCoreAPI instead)")

# 10. Optional live signed `.app` bundle entitlement & packaging verification.
if app_bundle is not None:
    if not app_bundle.exists():
        fail(f"--app bundle does not exist: {app_bundle}")
    else:
        for forbidden_subpath in (
            "Contents/Helpers/OpenVaultCore.app",
            "Contents/XPCServices/OpenVaultCore.xpc",
            "Contents/Library/LaunchAgents",
            "Contents/MacOS/OpenVaultSSHBridge",
        ):
            if (app_bundle / forbidden_subpath).exists():
                fail(f"{app_bundle}: obsolete v3 artifact '{forbidden_subpath}' must not exist")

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
            if live_app_ent.get("com.apple.security.app-sandbox") is not True:
                fail(f"{app_bundle}: com.apple.security.app-sandbox must be true")

        autofill_bundle = app_bundle / "Contents/PlugIns/OpenVaultAutoFill.appex"
        if not autofill_bundle.is_dir():
            fail(f"{app_bundle}: missing embedded Contents/PlugIns/OpenVaultAutoFill.appex")
        else:
            live_af_ent = extract_live_entitlements(autofill_bundle)
            if live_af_ent is not None:
                for key in live_af_ent.keys():
                    if key.startswith("com.apple.security.temporary-exception."):
                        fail(f"{autofill_bundle}: live AutoFill bundle carries forbidden temporary exception '{key}'")
                for key in ("com.apple.security.network.client", "com.apple.security.network.server"):
                    if key in live_af_ent:
                        fail(f"{autofill_bundle}: live AutoFill bundle must not hold '{key}'")
            embedded_sqlcipher = autofill_bundle / "Contents/Frameworks/SQLCipher.framework"
            if embedded_sqlcipher.exists():
                fail(f"{autofill_bundle}: AutoFill extension must not embed SQLCipher.framework")

        for candidate in app_bundle.rglob("*"):
            if "swiftsyntax" in candidate.name.lower():
                fail(f"{app_bundle}: forbidden SwiftSyntax artifact embedded at {candidate.relative_to(app_bundle)}")

        for binary in (
            app_bundle / "Contents/MacOS/OpenVault",
            app_bundle / "Contents/PlugIns/OpenVaultAutoFill.appex/Contents/MacOS/OpenVaultAutoFill",
        ):
            if binary.is_file():
                otool_proc = subprocess.run(["otool", "-L", str(binary)], capture_output=True, text=True)
                if otool_proc.returncode == 0 and "swiftsyntax" in otool_proc.stdout.lower():
                    fail(f"{binary.relative_to(app_bundle)}: must not link SwiftSyntax at runtime")

if failures:
    print("Security boundary verification FAILED:", file=sys.stderr)
    for item in failures:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

scope = f"repo + signed bundle ({app_bundle.name})" if app_bundle else "repo static checks"
print(f"OK: OpenVault v4 security & App Store compliance checks passed ({scope}).")
PY
