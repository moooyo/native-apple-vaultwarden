# OpenVault

OpenVault is a native Swift 6.2 client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

**Development database boundary:** schema 11 keeps permanent local cipher IDs (Folders and Sends are online-only and use server IDs). Use a fresh isolated development store. If an earlier build already remapped IDs, this build refuses to upgrade that store rather than guessing how to rewrite pending work. Keep the original store and matching build; do not reset it or open a schema 11 store with an older app.

## Architecture and current capabilities

- **Native host and AutoFill provider.** The sandboxed host runs VaultCore in process. The provider reads encrypted `.ovsnap` snapshots and stages events without linking SQLCipher or the host networking layer. The macOS host also contains an optional SSH agent.
- **Local saves and separate delivery status.** Personal item changes are committed in SQLCipher before delivery so offline edits and Passkey saves survive restarts. Concurrent remote edits park `.updateConflict` for explicit **Use Server** / **Keep Local Copy** review rather than silent overwrites or automatic 3-way merges. Text Sends and all folder operations (including folder creation during bulk import) are online-only direct server requests backed by a local read-only cache. Attachments and file Sends can be staged offline. Open **Sync Status** after reconnecting to continue a safe transfer or check an uncertain result. Discarding an upload removes only its local copy; it does not revoke a remote link.
- **Account isolation.** New local accounts are scoped by server profile and authenticated subject. Signing out retains encrypted records and pending work. Removing a settled account from this device is a separate action; it does not delete the server account.
- **Server address changes.** If your server has already moved, unlock the original account and choose **Relocate Server** in Settings. Review the destination and local work, then sign in to the new address. Only that account moves. Eligible queued personal items keep their local IDs. Resolve blocked work first and set up biometrics again afterward. This does not copy a vault between servers or merge accounts.
- **Search.** An unlocked per-account in-memory index (`InMemoryVaultIndex`) provides instant case- and diacritic-folded substring matching across English, CJK, and short 1–2 character tokens without writing a second search database to disk. Search uses a strict allowlist of non-secret fields; ordinary notes are searchable, while passwords, private keys, TOTP seeds, hidden fields, and reprompt-protected notes are never indexed. Locking or signing out wipes the index immediately.
- **Transfer.** Import Bitwarden JSON, encrypted JSON and CSV, Apple Passwords and browser CSV, 1Password 1PUX and credential exchange JSON. Export personal items to Bitwarden JSON, encrypted JSON or CSV. An import can resume from the original source; forgetting progress does not undo committed rows.
- **Self-hosted networking.** Configure endpoints, custom roots, SPKI pins, client certificates and headers before login or in settings. Header values and client credentials belong to the host-private Keychain. Website icons are opt-in.

See the [implementation overview](docs/ARCHITECTURE.md), [v5 design](docs/ARCHITECTURE_V5.md), [simplification plan](docs/V5_SIMPLIFICATION.md), [convergence plan](docs/V5_CONVERGENCE.md), [consistency hardening](docs/V5_CONSISTENCY.md), [delivery gates](docs/V5_DELIVERY.md) and [implementation evidence](docs/V5_EVIDENCE.md). The design is a target, not a claim of full protocol parity, device qualification or distribution approval.

## Build & Test

### Prerequisites

- macOS 26.0+ with Xcode 26+ (Swift 6.2)
- `xcodegen` (`brew install xcodegen`)
- An Apple Developer Team ID for signed macOS/iOS builds (Data Protection Keychain, App Groups, and system AutoFill/Passkeys)

### Run the Full Swift Testing Suite

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test
```

### Verify Static Security Boundaries

```sh
./Scripts/verify-security-boundaries.sh
```

To inspect a built macOS `.app` bundle's live signed entitlements and embedded `OpenVaultAutoFill.appex`:

```sh
./Scripts/verify-security-boundaries.sh --app /path/to/OpenVault.app
```

### Generate the Unified Xcode Project

OpenVault uses a single signed XcodeGen specification (`Config/project.yml`) targeting iOS 26.0 and macOS 26.0:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID> \
  xcodegen generate --spec Config/project.yml --project .
```

### Local Signing Defaults (`.openvault.signing.local`)

You can place local defaults in a gitignored `.openvault.signing.local` file at the repository root so export commands work with Automatic or Manual provisioning without repeating flags:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID>
OPENVAULT_BUNDLE_ID=dev.moooyo.openvault
# Optional overrides for Manual signing / Developer ID / Notarization:
# OPENVAULT_SIGN_IDENTITY=...
# OPENVAULT_NOTARIZE_PROFILE=...
# OPENVAULT_MACOS_APP_PROFILE=...
# OPENVAULT_MACOS_AUTOFILL_PROFILE=...
# OPENVAULT_MACOS_DEVID_APP_PROFILE=...
# OPENVAULT_MACOS_DEVID_AUTOFILL_PROFILE=...
# OPENVAULT_IOS_APP_PROFILE=...
# OPENVAULT_IOS_AUTOFILL_PROFILE=...
```

### Export Verified macOS Builds

```sh
# Fast local signed macOS build + security boundary check + install into /Applications
./Scripts/export-macos.sh --team <YOUR_TEAM_ID> --install

# Developer ID archive & export (xcodebuild archive + -exportArchive)
./Scripts/export-macos.sh --developer-id --team <YOUR_TEAM_ID>

# Developer ID archive, export, notarization, and stapling (--notarize-profile implies --developer-id)
./Scripts/export-macos.sh --developer-id --team <YOUR_TEAM_ID> --notarize-profile <PROFILE>
```

### Build & Export iOS / iPadOS Builds

```sh
# Archive and export a signed distributable .ipa (default --export-method: development)
./Scripts/build-ios.sh --ipa --team <YOUR_TEAM_ID>
./Scripts/build-ios.sh --ipa --export-method app-store-connect --team <YOUR_TEAM_ID>
./Scripts/build-ios.sh --ipa --export-method ad-hoc --team <YOUR_TEAM_ID>

# Build signed iOS/iPadOS app (including AutoFill extension) and install onto a connected device
./Scripts/build-ios.sh --destination device --team <YOUR_TEAM_ID> --install

# Build for iOS Simulator
./Scripts/build-ios.sh --destination simulator
```

### Local Vaultwarden Integration Tests

The disposable runner defaults to Vaultwarden 1.37.5. The device login and password/KDF change scenarios did not pass against 1.34.3. See the [operation matrix](docs/V5_INTEROP.md) for tested scope and limitations. Use synthetic accounts only.

```sh
# Uses local Docker/Podman or OPENVAULT_INTEGRATION_URL
./Scripts/test-integration.sh

# Or run a disposable Vaultwarden container on a remote SSH host over a loopback tunnel
./Scripts/test-integration.sh --ssh-host test-env
```

### Dual-Platform UI Automation & Screenshot Regression

```sh
# Run macOS offscreen Light/Dark captures + behavioral checks and iPhone/iPad XCUITests
./Scripts/test-ui-regression.sh

# Preserve exported PNG boards for visual review
./Scripts/test-ui-regression.sh --output-dir build/ui-review
```

## License

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultPrimitives/Resources/README.md), and `Sources/CArgon2` vendors unmodified upstream [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) (`20190702`, CC0 / Apache-2.0).
