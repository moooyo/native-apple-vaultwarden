#!/usr/bin/env bash
set -euo pipefail

# OpenVault Option A & Least-Privilege Security Boundary Guard.
#
# Verifies static repository invariants (entitlements, Info.plist, target dependency
# graph, redacted XPC API surface, and SQLCipher schema hygiene), and optionally
# inspects a built macOS `.app` bundle's live signed entitlements via `codesign`.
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


# 1. macOS UI entitlements: strictly allowlisted to sandbox + user-selected files only.
allowed_mac_ui_entitlements = {
    "com.apple.security.app-sandbox",
    "com.apple.security.files.user-selected.read-write",
}
for rel in [
    "Config/Entitlements/OpenVault-macOS.entitlements",
]:
    path = repo / rel
    data = load_plist(path)
    keys = set(data.keys())
    extra = sorted(keys - allowed_mac_ui_entitlements)
    missing = sorted(allowed_mac_ui_entitlements - keys)
    if extra:
        fail(f"{rel}: forbidden entitlement key(s) on macOS UI process: {', '.join(extra)}")
    if missing:
        fail(f"{rel}: missing required entitlement key(s): {', '.join(missing)}")
    if data.get("com.apple.security.app-sandbox") is not True:
        fail(f"{rel}: com.apple.security.app-sandbox must be true")

# 2. macOS UI Info.plist must not declare App Group or Keychain Access Group keys.
mac_info = load_plist(repo / "App/macOS/App/Info-macOS.plist")
for forbidden_key in ("OpenVaultAppGroupID", "OpenVaultKeychainAccessGroup", "OpenVaultPrivateKeychainAccessGroup"):
    if forbidden_key in mac_info:
        fail(f"App/macOS/App/Info-macOS.plist: forbidden key '{forbidden_key}' on zero-privilege UI process")

# 3. AutoFill extensions must NEVER hold network entitlements.
for rel in [
    "Config/Entitlements/OpenVaultAutoFill-macOS.entitlements",
    "Config/Entitlements/OpenVaultAutoFill-iOS.entitlements",
]:
    data = load_plist(repo / rel)
    for net_key in ("com.apple.security.network.client", "com.apple.security.network.server"):
        if net_key in data:
            fail(f"{rel}: AutoFill extension must not hold '{net_key}'")

# 4. Host Core/iOS Info.plists must declare process-private Keychain access group for session tokens.
for rel in [
    "App/macOS/CoreService/Info-CoreService.plist",
    "App/iOS/App/Info-iOS.plist",
]:
    info = load_plist(repo / rel)
    expected = "$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)"
    if info.get("OpenVaultPrivateKeychainAccessGroup") != expected:
        fail(f"{rel}: OpenVaultPrivateKeychainAccessGroup must equal '{expected}'")

# 5. XPC API surface must remain redacted (never transmit PlaintextCipher across VaultCoreServicing / XPCWireProtocol).
for rel in [
    "Sources/VaultCoreAPI/VaultCoreServicing.swift",
    "Sources/VaultCoreAPI/XPCWireProtocol.swift",
]:
    text = (repo / rel).read_text(encoding="utf-8")
    # Strip single-line comments so doc comments explaining the invariant do not false-positive.
    code_only = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))
    if re.search(r"\bPlaintextCipher\b", code_only):
        fail(f"{rel}: PlaintextCipher must not appear in XPC/Core API signatures")

# 6. macOS UI target (`OpenVault`) in Config/project.yml must not link privileged L0/L1/L2 modules directly.
project_spec = (repo / "Config/project.yml").read_text(encoding="utf-8")
mac_app_match = re.search(r"  OpenVault:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if not mac_app_match:
    fail("Config/project.yml: unable to locate OpenVault target")
else:
    mac_app_block = mac_app_match.group(1)
    forbidden_products = [
        "VaultCore",
        "VaultCrypto",
        "VaultKeyring",
        "VaultStorage",
        "VaultSecurityBridge",
        "VaultNetwork",
        "VaultSync",
        "VaultFido2",
        "VaultReader",
        "SSHAgentCore",
    ]
    for product in forbidden_products:
        if re.search(rf"product:\s*{re.escape(product)}\b", mac_app_block):
            fail(f"Config/project.yml: OpenVault target must not link privileged module '{product}'")

# 7. Fresh SQLCipher V1 DDL must not store refresh_token, remembered_device, or biometric_envelope.
schema_text = (repo / "Sources/VaultStorage/SchemaMigrations.swift").read_text(encoding="utf-8")
v1_match = re.search(r"private static func applyV1Schema\(.*?\n    \}", schema_text, re.S)
if not v1_match:
    fail("Sources/VaultStorage/SchemaMigrations.swift: unable to locate applyV1Schema")
else:
    v1_body = v1_match.group(0)
    if "refresh_token" in v1_body:
        fail("Sources/VaultStorage/SchemaMigrations.swift: applyV1Schema must not define refresh_token")
    if "remembered_device" in v1_body:
        fail("Sources/VaultStorage/SchemaMigrations.swift: applyV1Schema must not create remembered_device")
    if "biometric_envelope" in v1_body:
        fail("Sources/VaultStorage/SchemaMigrations.swift: applyV1Schema must not define biometric_envelope")

# 7b. Zero-SQLCipher AutoFill invariant: VaultReader and AutoFill targets must never link VaultStorage or SQLCipher.
package_swift = (repo / "Package.swift").read_text(encoding="utf-8")
vr_match = re.search(r'\.target\(\s*name:\s*"VaultReader".*?\n        \),', package_swift, re.S)
if not vr_match:
    fail("Package.swift: unable to locate VaultReader target")
else:
    vr_block = vr_match.group(0)
    for forbidden in ("VaultStorage", "SQLCipher"):
        if forbidden in vr_block:
            fail(f"Package.swift: VaultReader must not depend on '{forbidden}'")

af_match = re.search(r"  AutoFillExtensionBase:\n(.*?)(?=\ntargets:|\n  [A-Za-z0-9_-]+:|\Z)", project_spec, re.S)
if not af_match:
    fail("Config/project.yml: unable to locate AutoFillExtensionBase template")
else:
    af_block = af_match.group(1)
    for forbidden in ("VaultStorage", "SQLCipher"):
        if forbidden in af_block:
            fail(f"Config/project.yml: AutoFillExtensionBase must not depend on '{forbidden}'")

mac_af_match = re.search(r"  OpenVaultAutoFill-macOS:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if mac_af_match and "SQLCipher" in mac_af_match.group(1):
    fail("Config/project.yml: OpenVaultAutoFill-macOS must not embed SQLCipher.framework")

# 7c. Independent OpenVaultSSHBridge invariants:
#   - OpenVaultCore.xpc no longer holds home-directory socket temporary exceptions.
#   - OpenVaultSSHBridge holds zero network and zero Keychain entitlements, and never links
#     VaultStorage, SQLCipher, VaultKeyring, VaultNetwork, or VaultCore.
core_ent = load_plist(repo / "Config/Entitlements/OpenVaultCore-xpc.entitlements")
if "com.apple.security.temporary-exception.files.home-relative-path.read-write" in core_ent:
    fail("Config/Entitlements/OpenVaultCore-xpc.entitlements: home-dir SSH socket exception belongs on OpenVaultSSHBridge, not Core")

ssh_bridge_ent = load_plist(repo / "Config/Entitlements/OpenVaultSSHBridge.entitlements")
for forbidden_bridge_ent in (
    "com.apple.security.network.client",
    "com.apple.security.network.server",
    "keychain-access-groups",
):
    if forbidden_bridge_ent in ssh_bridge_ent:
        fail(f"Config/Entitlements/OpenVaultSSHBridge.entitlements: SSH bridge must not hold '{forbidden_bridge_ent}'")

ssh_bridge_match = re.search(r"  OpenVaultSSHBridge:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if not ssh_bridge_match:
    fail("Config/project.yml: unable to locate OpenVaultSSHBridge target")
else:
    ssh_bridge_block = ssh_bridge_match.group(1)
    for forbidden in ("VaultStorage", "SQLCipher", "VaultKeyring", "VaultNetwork", "VaultCore", "VaultSync"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", ssh_bridge_block):
            fail(f"Config/project.yml: OpenVaultSSHBridge must not link '{forbidden}'")

# 8. Optional live signed `.app` bundle entitlement verification.
if app_bundle is not None:
    if not app_bundle.exists():
        fail(f"--app bundle does not exist: {app_bundle}")
    else:
        proc = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", str(app_bundle)],
            capture_output=True,
            text=False,
        )
        if proc.returncode != 0:
            fail(f"codesign entitlement extraction failed for {app_bundle}: {proc.stderr.decode(errors='replace').strip()}")
        else:
            raw_xml = proc.stdout
            xml_start = raw_xml.find(b"<?xml")
            if xml_start < 0:
                fail(f"{app_bundle}: missing XML entitlements payload")
            else:
                live_entitlements = plistlib.loads(raw_xml[xml_start:])
                forbidden_live = [
                    "keychain-access-groups",
                    "com.apple.security.application-groups",
                    "com.apple.security.network.client",
                    "com.apple.security.network.server",
                    "com.apple.security.cs.disable-library-validation",
                ]
                for key in forbidden_live:
                    if key in live_entitlements:
                        fail(f"{app_bundle}: live signed macOS UI bundle carries forbidden entitlement '{key}'")

        autofill_bundle = app_bundle / "Contents/PlugIns/OpenVaultAutoFill.appex"
        if autofill_bundle.exists():
            af_proc = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", str(autofill_bundle)],
                capture_output=True,
                text=False,
            )
            if af_proc.returncode == 0:
                af_xml = af_proc.stdout
                af_start = af_xml.find(b"<?xml")
                if af_start < 0:
                    fail(f"{autofill_bundle}: missing XML entitlements payload")
                else:
                    af_ent = plistlib.loads(af_xml[af_start:])
                    for key in ("com.apple.security.network.client", "com.apple.security.network.server"):
                        if key in af_ent:
                            fail(f"{autofill_bundle}: live signed AutoFill extension carries forbidden entitlement '{key}'")
            embedded_sqlcipher = autofill_bundle / "Contents/Frameworks/SQLCipher.framework"
            if embedded_sqlcipher.exists():
                fail(f"{autofill_bundle}: AutoFill extension must not embed SQLCipher.framework")

if failures:
    print("Security boundary verification FAILED:", file=sys.stderr)
    for item in failures:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

scope = f"repo + signed bundle ({app_bundle.name})" if app_bundle else "repo static checks"
print(f"OK: OpenVault security boundary checks passed ({scope}).")
PY
