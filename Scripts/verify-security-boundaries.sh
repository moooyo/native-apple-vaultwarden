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


# 1. macOS UI entitlements: strictly allowlisted to sandbox + user-selected files + single core-ui Mach lookup.
allowed_mac_ui_entitlements = {
    "com.apple.security.app-sandbox",
    "com.apple.security.files.user-selected.read-write",
    "com.apple.security.temporary-exception.mach-lookup.global-name",
}
expected_mac_ui_mach_lookup = ["$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ui"]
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
    mach_lookup = data.get("com.apple.security.temporary-exception.mach-lookup.global-name")
    if mach_lookup != expected_mac_ui_mach_lookup:
        fail(
            f"{rel}: temporary-exception.mach-lookup.global-name must equal "
            f"{expected_mac_ui_mach_lookup!r} (got {mach_lookup!r})"
        )
    if isinstance(mach_lookup, list):
        for entry in mach_lookup:
            if not isinstance(entry, str) or "core-ssh" in entry or "*" in entry:
                fail(f"{rel}: forbidden Mach lookup entry '{entry}'")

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

# 6. macOS UI target (`OpenVault`) in Config/project.yml must not link privileged engine modules directly.
project_spec = (repo / "Config/project.yml").read_text(encoding="utf-8")
mac_app_match = re.search(r"  OpenVault:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if not mac_app_match:
    fail("Config/project.yml: unable to locate OpenVault target")
else:
    mac_app_block = mac_app_match.group(1)
    forbidden_products = [
        "VaultCore",
        "VaultAutoFillEngine",
        "SQLCipher",
    ]
    for product in forbidden_products:
        if re.search(rf"product:\s*{re.escape(product)}\b", mac_app_block):
            fail(f"Config/project.yml: OpenVault target must not link privileged module '{product}'")

# 7. Fresh SQLCipher V1 DDL must not store refresh_token, remembered_device, or biometric_envelope.
schema_text = (repo / "Sources/VaultCore/Storage/SchemaMigrations.swift").read_text(encoding="utf-8")
v1_match = re.search(r"private static func applyV1Schema\(.*?\n    \}", schema_text, re.S)
if not v1_match:
    fail("Sources/VaultCore/Storage/SchemaMigrations.swift: unable to locate applyV1Schema")
else:
    v1_body = v1_match.group(0)
    if "refresh_token" in v1_body:
        fail("Sources/VaultCore/Storage/SchemaMigrations.swift: applyV1Schema must not define refresh_token")
    if "remembered_device" in v1_body:
        fail("Sources/VaultCore/Storage/SchemaMigrations.swift: applyV1Schema must not create remembered_device")
    if "biometric_envelope" in v1_body:
        fail("Sources/VaultCore/Storage/SchemaMigrations.swift: applyV1Schema must not define biometric_envelope")
    if "cipher_fts" in v1_body or "cipher_search_meta" in v1_body:
        fail("Sources/VaultCore/Storage/SchemaMigrations.swift: applyV1Schema must not store plaintext search tables in device-keyed main DB")

v6_match = re.search(r"private static func applyV6Schema\(.*?\n    \}", schema_text, re.S)
if not v6_match:
    fail("Sources/VaultCore/Storage/SchemaMigrations.swift: missing applyV6Schema purging legacy plaintext search tables")
else:
    v6_body = v6_match.group(0)
    if "DROP TABLE IF EXISTS cipher_fts" not in v6_body or "DROP TABLE IF EXISTS cipher_search_meta" not in v6_body:
        fail("Sources/VaultCore/Storage/SchemaMigrations.swift: applyV6Schema must drop cipher_fts and cipher_search_meta from main DB")

# 7b. Zero-SQLCipher AutoFill invariant: VaultAutoFillEngine and AutoFill targets must never link VaultCore or SQLCipher.
package_swift = (repo / "Package.swift").read_text(encoding="utf-8")
vr_match = re.search(r'\.target\(\s*name:\s*"VaultAutoFillEngine".*?\n        \),', package_swift, re.S)
if not vr_match:
    fail("Package.swift: unable to locate VaultAutoFillEngine target")
else:
    vr_block = vr_match.group(0)
    for forbidden in ("VaultCore", "SQLCipher"):
        if forbidden in vr_block:
            fail(f"Package.swift: VaultAutoFillEngine must not depend on '{forbidden}'")

af_match = re.search(r"  AutoFillExtensionBase:\n(.*?)(?=\ntargets:|\n  [A-Za-z0-9_-]+:|\Z)", project_spec, re.S)
if not af_match:
    fail("Config/project.yml: unable to locate AutoFillExtensionBase template")
else:
    af_block = af_match.group(1)
    for forbidden in ("VaultCore", "SQLCipher"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", af_block):
            fail(f"Config/project.yml: AutoFillExtensionBase must not depend on '{forbidden}'")

mac_af_match = re.search(r"  OpenVaultAutoFill-macOS:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if mac_af_match and "SQLCipher" in mac_af_match.group(1):
    fail("Config/project.yml: OpenVaultAutoFill-macOS must not embed SQLCipher.framework")

# 7c. Independent OpenVaultSSHBridge invariants:
#   - OpenVaultCore.app no longer holds home-directory socket temporary exceptions.
#   - OpenVaultSSHBridge holds zero App Group, zero network, and zero Keychain entitlements,
#     strictly allows only `core-ssh` Mach lookup + SSH socket paths, and never links
#     VaultCore, VaultAutoFillEngine, VaultUI, or SQLCipher.
core_ent = load_plist(repo / "Config/Entitlements/OpenVaultCore-xpc.entitlements")
if "com.apple.security.temporary-exception.files.home-relative-path.read-write" in core_ent:
    fail("Config/Entitlements/OpenVaultCore-xpc.entitlements: home-dir SSH socket exception belongs on OpenVaultSSHBridge, not Core")

allowed_ssh_bridge_entitlements = {
    "com.apple.security.app-sandbox",
    "com.apple.security.temporary-exception.mach-lookup.global-name",
    "com.apple.security.temporary-exception.files.home-relative-path.read-write",
}
expected_ssh_bridge_mach_lookup = ["$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ssh"]
ssh_bridge_ent = load_plist(repo / "Config/Entitlements/OpenVaultSSHBridge.entitlements")
ssh_bridge_keys = set(ssh_bridge_ent.keys())
extra_bridge_ent = sorted(ssh_bridge_keys - allowed_ssh_bridge_entitlements)
missing_bridge_ent = sorted(allowed_ssh_bridge_entitlements - ssh_bridge_keys)
if extra_bridge_ent:
    fail(f"Config/Entitlements/OpenVaultSSHBridge.entitlements: forbidden entitlement key(s): {', '.join(extra_bridge_ent)}")
if missing_bridge_ent:
    fail(f"Config/Entitlements/OpenVaultSSHBridge.entitlements: missing required entitlement key(s): {', '.join(missing_bridge_ent)}")
if ssh_bridge_ent.get("com.apple.security.app-sandbox") is not True:
    fail("Config/Entitlements/OpenVaultSSHBridge.entitlements: com.apple.security.app-sandbox must be true")
bridge_mach_lookup = ssh_bridge_ent.get("com.apple.security.temporary-exception.mach-lookup.global-name")
if bridge_mach_lookup != expected_ssh_bridge_mach_lookup:
    fail(
        "Config/Entitlements/OpenVaultSSHBridge.entitlements: temporary-exception.mach-lookup.global-name "
        f"must equal {expected_ssh_bridge_mach_lookup!r} (got {bridge_mach_lookup!r})"
    )
if isinstance(bridge_mach_lookup, list):
    for entry in bridge_mach_lookup:
        if not isinstance(entry, str) or "core-ui" in entry or "*" in entry:
            fail(f"Config/Entitlements/OpenVaultSSHBridge.entitlements: forbidden Mach lookup entry '{entry}'")

ssh_bridge_info = load_plist(repo / "App/macOS/SSHBridge/Info-SSHBridge.plist")
for forbidden_bridge_info_key in ("OpenVaultAppGroupID", "OpenVaultKeychainAccessGroup", "OpenVaultPrivateKeychainAccessGroup"):
    if forbidden_bridge_info_key in ssh_bridge_info:
        fail(f"App/macOS/SSHBridge/Info-SSHBridge.plist: forbidden key '{forbidden_bridge_info_key}' on App-Group-free SSH bridge")

ssh_bridge_match = re.search(r"  OpenVaultSSHBridge:\n(.*?)(?=\n  [A-Za-z0-9_-]+:|\nschemes:|\Z)", project_spec, re.S)
if not ssh_bridge_match:
    fail("Config/project.yml: unable to locate OpenVaultSSHBridge target")
else:
    ssh_bridge_block = ssh_bridge_match.group(1)
    for forbidden in ("VaultCore", "VaultAutoFillEngine", "VaultUI", "SQLCipher"):
        if re.search(rf"product:\s*{re.escape(forbidden)}\b", ssh_bridge_block):
            fail(f"Config/project.yml: OpenVaultSSHBridge must not link '{forbidden}'")

# 7d. Nested OpenVaultCore.app Mach Agent & LaunchAgent templates invariants.
core_info = load_plist(repo / "App/macOS/CoreService/Info-CoreService.plist")
if core_info.get("CFBundlePackageType") != "APPL":
    fail("App/macOS/CoreService/Info-CoreService.plist: CFBundlePackageType must be 'APPL'")
if core_info.get("LSBackgroundOnly") is not True:
    fail("App/macOS/CoreService/Info-CoreService.plist: LSBackgroundOnly must be true")
if "XPCService" in core_info:
    fail("App/macOS/CoreService/Info-CoreService.plist: obsolete XPCService dictionary must be removed")
if "OpenVaultSSHBridgeMachService" in core_info:
    fail("App/macOS/CoreService/Info-CoreService.plist: obsolete reverse OpenVaultSSHBridgeMachService must be removed")

core_tpl_path = repo / "App/macOS/CoreService/dev.moooyo.openvault.core.plist.in"
bridge_tpl_path = repo / "App/macOS/SSHBridge/dev.moooyo.openvault.ssh-bridge.plist.in"
legacy_bridge_plist = repo / "App/macOS/SSHBridge/dev.moooyo.openvault.ssh-bridge.plist"
if legacy_bridge_plist.exists():
    fail("App/macOS/SSHBridge/dev.moooyo.openvault.ssh-bridge.plist: legacy static plist must be replaced by .plist.in template")
if not core_tpl_path.exists():
    fail("App/macOS/CoreService/dev.moooyo.openvault.core.plist.in: missing Core LaunchAgent template")
else:
    core_tpl = load_plist(core_tpl_path)
    if core_tpl.get("BundleProgram") != "Contents/Helpers/OpenVaultCore.app/Contents/MacOS/OpenVaultCore":
        fail("dev.moooyo.openvault.core.plist.in: unexpected BundleProgram")
    if core_tpl.get("ProcessType") != "Interactive":
        fail("dev.moooyo.openvault.core.plist.in: ProcessType must be Interactive")
    if core_tpl.get("RunAtLoad") is not False or core_tpl.get("KeepAlive") is not False:
        fail("dev.moooyo.openvault.core.plist.in: RunAtLoad and KeepAlive must both be false")
    expected_mach = {
        "__DEVELOPMENT_TEAM__.__OPENVAULT_BUNDLE_ID__.shared.core-ui": True,
        "__DEVELOPMENT_TEAM__.__OPENVAULT_BUNDLE_ID__.shared.core-ssh": True,
    }
    if core_tpl.get("MachServices") != expected_mach:
        fail(f"dev.moooyo.openvault.core.plist.in: MachServices must equal {expected_mach!r}")

if not bridge_tpl_path.exists():
    fail("App/macOS/SSHBridge/dev.moooyo.openvault.ssh-bridge.plist.in: missing SSHBridge LaunchAgent template")
else:
    bridge_tpl = load_plist(bridge_tpl_path)
    if bridge_tpl.get("RunAtLoad") is not True:
        fail("dev.moooyo.openvault.ssh-bridge.plist.in: RunAtLoad must be true")
    if "MachServices" in bridge_tpl:
        fail("dev.moooyo.openvault.ssh-bridge.plist.in: SSHBridge must expose ZERO MachServices")

# 8. Optional live signed `.app` bundle entitlement & Mach Agent packaging verification.
if app_bundle is not None:
    if not app_bundle.exists():
        fail(f"--app bundle does not exist: {app_bundle}")
    else:
        ui_live_info = load_plist(app_bundle / "Contents/Info.plist")
        expected_ui_mach = ui_live_info.get("OpenVaultCoreUIMachService", "")
        if not isinstance(expected_ui_mach, str) or not expected_ui_mach.endswith(".shared.core-ui") or "$(" in expected_ui_mach:
            fail(f"{app_bundle}: invalid OpenVaultCoreUIMachService '{expected_ui_mach}' in Info.plist")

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

                allowed_live_ui_keys = {
                    "com.apple.security.app-sandbox",
                    "com.apple.security.files.user-selected.read-write",
                    "com.apple.security.temporary-exception.mach-lookup.global-name",
                    "com.apple.application-identifier",
                    "com.apple.developer.team-identifier",
                    "com.apple.security.get-task-allow",
                }
                extra_live = sorted(set(live_entitlements.keys()) - allowed_live_ui_keys)
                if extra_live:
                    fail(f"{app_bundle}: unexpected live entitlement key(s) on macOS UI bundle: {', '.join(extra_live)}")

                live_mach = live_entitlements.get("com.apple.security.temporary-exception.mach-lookup.global-name")
                if live_mach != [expected_ui_mach]:
                    fail(
                        f"{app_bundle}: live UI mach-lookup exception must equal [{expected_ui_mach!r}] "
                        f"(got {live_mach!r})"
                    )
                if isinstance(live_mach, list):
                    for entry in live_mach:
                        if not isinstance(entry, str) or "core-ssh" in entry or "*" in entry or "$(" in entry:
                            fail(f"{app_bundle}: forbidden live UI Mach lookup entry '{entry}'")

        # Nested OpenVaultCore.app helper verification (and absence of legacy OpenVaultCore.xpc).
        legacy_xpc = app_bundle / "Contents/XPCServices/OpenVaultCore.xpc"
        if legacy_xpc.exists():
            fail(f"{app_bundle}: legacy Contents/XPCServices/OpenVaultCore.xpc must not exist")

        core_helper = app_bundle / "Contents/Helpers/OpenVaultCore.app"
        if not core_helper.is_dir():
            fail(f"{app_bundle}: missing nested helper bundle Contents/Helpers/OpenVaultCore.app")
        else:
            core_profile = core_helper / "Contents/embedded.provisionprofile"
            if not core_profile.is_file():
                fail(f"{core_helper}: missing embedded.provisionprofile")
            core_live_info = load_plist(core_helper / "Contents/Info.plist")
            if core_live_info.get("CFBundlePackageType") != "APPL" or core_live_info.get("LSBackgroundOnly") is not True:
                fail(f"{core_helper}: Info.plist must specify CFBundlePackageType=APPL and LSBackgroundOnly=true")
            core_ui_mach = core_live_info.get("OpenVaultCoreUIMachService", "")
            core_ssh_mach = core_live_info.get("OpenVaultCoreSSHMachService", "")
            if core_ui_mach != expected_ui_mach:
                fail(f"{core_helper}: OpenVaultCoreUIMachService '{core_ui_mach}' does not match UI '{expected_ui_mach}'")
            if not isinstance(core_ssh_mach, str) or not core_ssh_mach.endswith(".shared.core-ssh") or "$(" in core_ssh_mach:
                fail(f"{core_helper}: invalid OpenVaultCoreSSHMachService '{core_ssh_mach}'")

            # Verify rendered LaunchAgent plists in Contents/Library/LaunchAgents/.
            core_plist_name = ui_live_info.get("OpenVaultCoreLaunchAgentPlist", "dev.moooyo.openvault.core.plist")
            bridge_plist_name = ui_live_info.get("OpenVaultSSHBridgeLaunchAgentPlist", "dev.moooyo.openvault.ssh-bridge.plist")
            rendered_core_plist = app_bundle / "Contents/Library/LaunchAgents" / core_plist_name
            rendered_bridge_plist = app_bundle / "Contents/Library/LaunchAgents" / bridge_plist_name

            for label, plist_path in [("core", rendered_core_plist), ("ssh-bridge", rendered_bridge_plist)]:
                if not plist_path.is_file():
                    fail(f"{app_bundle}: missing rendered LaunchAgent plist {plist_path.relative_to(app_bundle)}")
                    continue
                raw_text = plist_path.read_text(encoding="utf-8")
                if re.search(r"(__[A-Z0-9_]+__|\$\(|\$\{)", raw_text):
                    fail(f"{plist_path}: contains unexpanded template or Xcode build-setting placeholder")

            if rendered_core_plist.is_file():
                core_agent = load_plist(rendered_core_plist)
                expected_rendered_mach = {core_ui_mach: True, core_ssh_mach: True}
                if core_agent.get("MachServices") != expected_rendered_mach:
                    fail(
                        f"{rendered_core_plist}: MachServices {core_agent.get('MachServices')!r} "
                        f"must equal {expected_rendered_mach!r}"
                    )
                if core_agent.get("BundleProgram") != "Contents/Helpers/OpenVaultCore.app/Contents/MacOS/OpenVaultCore":
                    fail(f"{rendered_core_plist}: unexpected BundleProgram '{core_agent.get('BundleProgram')}'")

            if rendered_bridge_plist.is_file():
                bridge_agent = load_plist(rendered_bridge_plist)
                if "MachServices" in bridge_agent:
                    fail(f"{rendered_bridge_plist}: rendered SSHBridge LaunchAgent must have ZERO MachServices")

            ssh_bridge_bin = app_bundle / "Contents/MacOS/OpenVaultSSHBridge"
            if ssh_bridge_bin.is_file():
                sb_proc = subprocess.run(
                    ["codesign", "-d", "--entitlements", ":-", str(ssh_bridge_bin)],
                    capture_output=True,
                    text=False,
                )
                if sb_proc.returncode == 0:
                    sb_xml = sb_proc.stdout
                    sb_start = sb_xml.find(b"<?xml")
                    if sb_start < 0:
                        fail(f"{ssh_bridge_bin}: missing XML entitlements payload")
                    else:
                        sb_ent = plistlib.loads(sb_xml[sb_start:])
                        for forbidden_key in (
                            "com.apple.security.application-groups",
                            "keychain-access-groups",
                            "com.apple.security.network.client",
                            "com.apple.security.network.server",
                        ):
                            if forbidden_key in sb_ent:
                                fail(f"{ssh_bridge_bin}: live signed SSHBridge carries forbidden entitlement '{forbidden_key}'")
                        sb_mach = sb_ent.get("com.apple.security.temporary-exception.mach-lookup.global-name")
                        if sb_mach != [core_ssh_mach]:
                            fail(
                                f"{ssh_bridge_bin}: live SSHBridge mach-lookup exception must equal [{core_ssh_mach!r}] "
                                f"(got {sb_mach!r})"
                            )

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

        # Verify ZERO SwiftSyntax / libSwiftSyntax runtime artifacts are embedded or linked.
        for candidate in app_bundle.rglob("*"):
            lowered = candidate.name.lower()
            if "swiftsyntax" in lowered:
                fail(f"{app_bundle}: forbidden build-time SwiftSyntax artifact embedded at {candidate.relative_to(app_bundle)}")

        binaries_to_check = [
            app_bundle / "Contents/MacOS/OpenVault",
            app_bundle / "Contents/MacOS/OpenVaultSSHBridge",
            app_bundle / "Contents/Helpers/OpenVaultCore.app/Contents/MacOS/OpenVaultCore",
            app_bundle / "Contents/PlugIns/OpenVaultAutoFill.appex/Contents/MacOS/OpenVaultAutoFill",
        ]
        for binary in binaries_to_check:
            if binary.is_file():
                otool_proc = subprocess.run(
                    ["otool", "-L", str(binary)],
                    capture_output=True,
                    text=True,
                )
                if otool_proc.returncode == 0 and "swiftsyntax" in otool_proc.stdout.lower():
                    fail(f"{binary.relative_to(app_bundle)}: must not link SwiftSyntax at runtime")

if failures:
    print("Security boundary verification FAILED:", file=sys.stderr)
    for item in failures:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

scope = f"repo + signed bundle ({app_bundle.name})" if app_bundle else "repo static checks"
print(f"OK: OpenVault security boundary checks passed ({scope}).")
PY
