# OpenVault

OpenVault is a native Swift 6.2 personal client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**, with **zero third-party SwiftPM dependencies**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Architecture & Capabilities

- **Online-first host with atomic encrypted file cache (`VaultFileStore`).** Host mutations (Ciphers, Folders, Attachments, and Sends) call the Vaultwarden API directly and persist rebuildable E2EE (`EncString`) per-account JSON mirrors (`accounts.json`, `preferences.json`, `accounts/<tag>/vault-cache.json`, `accounts/<tag>/local-state.json`) under `0o700`/`0o600` POSIX permissions, `FileProtectionType.complete` (iOS), and iCloud backup exclusion. Zero SQLite3, zero background database suspension, and offline host mutations fail closed.
- **Multi-account storage · single-active unlocked session (`VaultSession`).** Stores multiple personal accounts with per-account isolation while strictly keeping at most one unlocked `UserKey` in memory at a time. Switching accounts or locking atomically increments a monotonic `generation` counter, wipes `VaultKeyring`, clears decrypted summaries/search documents, and cancels in-flight syncs. Pure personal vault — remote organization ciphers (`organizationId != nil`) are skipped cleanly on sync.
- **Zero-network AutoFill & Passkey extension (`OVS2`).** `OpenVaultAutoFill.appex` reads a single-sealed AES-256-GCM authenticated `OVS2` snapshot (`<accountTag>.ovsnap`) under `HKDF(UserKey)` without linking networking, `VaultCore`, or `VaultUI`. New passwords, passkeys, WebAuthn `signCount` updates, relying-party credential reports, and conditional passkey upgrades are queued in an encrypted App Group inbox file (`AutoFillEventInbox`, `<accountTag>.ovbox`) and drained online by the host app.
- **Direct in-memory filtering & sorting.** Unlocked personal vaults filter, search, and sort `CipherSummary` + non-secret `SearchDocumentCipher` entries directly in memory with zero pagination or duplicate client-side filter layers.
- **2FA sign-in, Sends, Cloudflare Access headers & macOS SSH Agent.** Supports 2FA sign-in (Authenticator/TOTP, Email, WebAuthn/FIDO2, YubiKey, Duo), online-only text and file Sends, custom server endpoints and reverse-proxy HTTP headers (e.g. Cloudflare Access) over streaming byte-capped `URLSession.bytes` transport, and an isolated macOS-only `VaultSSHAgent` (`~/.openvault/agent.sock`, event-driven `DispatchSource`, CryptoKit `Ed25519`/`ECDSA` signing, Homebrew/Nix compatible) with headless system Touch ID approval.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the current system architecture. Historical design records are preserved under `docs/archive/`.

## Build & Test

### Prerequisites

- macOS 26.0+ with Xcode 26+ (Swift 6.2)
- `xcodegen` (`brew install xcodegen`)
- An Apple Developer Team ID for signed macOS/iOS builds (Data Protection Keychain, App Groups, and system AutoFill/Passkeys)

### Run the Full Swift Testing Suite

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test --disable-automatic-resolution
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

OpenVault uses a single XcodeGen specification (`project.yml`) targeting iOS 26.0 and macOS 26.0:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID> xcodegen generate
```

### Local Signing Defaults (`.openvault.signing.local`)

You can place local defaults in a gitignored `.openvault.signing.local` file at the repository root so export commands work with Automatic or Manual provisioning without repeating flags:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID>
OPENVAULT_BUNDLE_ID=dev.moooyo.openvault
```

### Export Verified macOS Builds

```sh
# Fast local signed macOS build + security boundary check + install into /Applications
./Scripts/export-macos.sh --team <YOUR_TEAM_ID> --install

# Developer ID archive & export (xcodebuild archive + -exportArchive)
./Scripts/export-macos.sh --developer-id --team <YOUR_TEAM_ID>

# Developer ID archive, export, notarization, and stapling
./Scripts/export-macos.sh --developer-id --team <YOUR_TEAM_ID> --notarize-profile <PROFILE>
```

### Build & Export iOS / iPadOS Builds

```sh
# Archive and export a signed distributable .ipa
./Scripts/build-ios.sh --ipa --team <YOUR_TEAM_ID>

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

## License

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultPrimitives/Resources/README.md), and `Sources/CArgon2` vendors unmodified upstream [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) (`20190702`, CC0 / Apache-2.0).
