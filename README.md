# OpenVault

OpenVault is a native Swift 6.2 personal client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Architecture & Capabilities

- **Online-first host with rebuildable encrypted cache.** Host mutations (Ciphers, Folders, Attachments, and Sends) call the Vaultwarden API directly and update the local SQLCipher cache (`SchemaMigrations.currentVersion == 1`) and in-memory search index upon server confirmation. Offline host mutations fail closed without mutating cached state.
- **Zero-network, zero-SQLCipher AutoFill & Passkey extension.** `OpenVaultAutoFill.appex` reads an atomic single-file AES-256-GCM snapshot (`snapshot.ovsnap`, encrypted under `HKDF(UserKey)`) without linking SQLCipher or networking. New passwords, passkeys, monotonic WebAuthn `signCount` updates, relying-party credential reports, and background conditional passkey upgrades are sealed into `AutoFillEventInbox` and drained online by the host app.
- **Multi-account & organizations.** Supports switching signed-in accounts, per-server-profile `(profile_id, remote_id)` isolation, multi-account `LockFreeAutoFillLease`, cross-account `ASCredentialIdentityStore` coordination, organization key unwrapping, collection assignment, and permission enforcement (`edit`, `viewPassword`, `reprompt`). Sign-out immediately wipes that account's local cache, AutoFill snapshot, inbox files, and Keychain material without deleting server data.
- **In-memory zero-secret search.** Each unlocked account builds a fast in-memory `InMemoryVaultIndex` over non-secret fields (English, CJK, and short 1–2 character tokens). Passwords, TOTP seeds, private keys, hidden fields, and reprompt-protected notes are never indexed, and locking or signing out wipes the index immediately.
- **Account security, Sends, Transfer & macOS SSH Agent.** Includes in-app master password / KDF changes, 2FA management (TOTP setup/disable/recovery codes), Login with Device approval, online-only text and file Sends, single-pass online import/export (Bitwarden JSON, Encrypted JSON, CSV, 1Password 1PUX, and CXF), Homelab networking (custom endpoints, custom Root CA, SPKI pins, mTLS, custom headers), and a sandbox-native macOS SSH Agent with interactive approval.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the current system architecture and [docs/ONLINE_FIRST_SIMPLIFICATION.md](docs/ONLINE_FIRST_SIMPLIFICATION.md) for the simplification record. Historical V4/V5 design proposals are preserved under `docs/archive/`.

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

```sh
# Uses local Docker/Podman or OPENVAULT_INTEGRATION_URL (synthetic accounts only)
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
