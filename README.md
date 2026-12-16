# OpenVault

OpenVault is a native Swift 6.2 personal client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**, with **zero third-party SwiftPM dependencies**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Architecture & Capabilities (V7)

- **Single personal account · online-first host with shared App Group SQLite cache (`VaultSQLiteStore`).** Host mutations (Ciphers, Folders, and Attachments) call the Vaultwarden REST API directly and fail closed when offline. E2EE (`EncString`) ciphers, folders, sealed display indexes, and local preferences live in a single system `libsqlite3` database (`openvault.sqlite3`, `0o600`, `PRAGMA journal_mode=DELETE`, prepared-statement cache, read-only fast path, atomic `BEGIN IMMEDIATE` transactions, and explicit `closeConnection()` on iOS background transitions to prevent `0xdead10cc`).
- **Lightweight revision-date sync (`VaultSession` + `VaultSyncService`).** Checks `/api/accounts/revision-date` on unlock, foreground, and periodic intervals, fetching `/api/sync` only when the remote revision advances (and rejecting incomplete responses fail-closed before touching local cache). Pure personal vault — remote organization ciphers (`organizationId != nil`) are skipped cleanly on sync.
- **Pure zero-network AutoFill & Passkey extension (`OpenVaultAutoFill.appex`).** Holds zero network entitlements (`com.apple.security.network.client` / `server` forbidden) and never receives OAuth tokens. Resolves passwords, TOTP codes, passkeys, and iOS 26.2 text-insert/save/generate requests locally in O(1) via HMAC-indexed AES-256-GCM sealed `display_index` rows + single-row cipher reads. All AutoFill writes (new passkeys, confirmed/draft password saves, coalesced monotonic WebAuthn `signCount` bumps, conditional passkey upgrades, and relying-party updates) commit atomically to the local encrypted SQLite `outbox_mutations` queue and wake the host app via Darwin notification to drain online.
- **Pure in-process macOS SSH Agent (`VaultSSHAgent`).** Served directly from the menu-bar-resident `OpenVault.app` at `~/.openvault/agent.sock` (no standalone helper app or `SMAppService` LaunchAgent). Supports Ed25519, ECDSA, and RSA (`rsa-sha2-256`/`512`), `session-bind@openssh.com`, per-`(peer, destination, key)` approval caching (`askEveryTime` / `cache15Minutes` / `untilVaultLocks`), Touch ID + clamshell login-password fallback, and synchronous relock after temporary signing unlock.
- **2FA sign-in & Homelab custom HTTP headers.** Supports 2FA sign-in (Authenticator/TOTP, Email, WebAuthn/FIDO2, YubiKey, Duo), custom server endpoints, and reverse-proxy HTTP headers (e.g. Cloudflare Access) stored strictly in host-private Keychain over streaming byte-capped `URLSession.bytes` transport.
- **Store-first OS 26 SwiftUI (`VaultStore`).** Single `@MainActor @Observable` store driving synchronous in-memory search/filter/sort projections, live TOTP codes, and native macOS/iOS 26 Liquid Glass workspaces.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the current V7 system architecture. Historical design records are preserved under `docs/archive/`.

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
