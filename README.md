# OpenVault

OpenVault is a native Swift 6.2 client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Highlights (Architecture v3)

- **6 Security-Boundary Modules**: Consolidated SwiftPM dependency graph built strictly around privilege boundaries — `CArgon2`, `VaultPrimitives`, `VaultCoreAPI` (with build-time-only `@CoreRPC` Swift Macro plugin `VaultCoreAPIMacros`), `VaultAutoFillEngine`, `VaultCore`, and `VaultUI` — with zero runtime `swift-syntax` shipping into app bundles.
- **Process-Isolated `OpenVaultCore.app` Mach Agent**: On macOS, `OpenVault.app` is a zero-privilege sandboxed UI shell (no App Group, no Keychain, no network entitlements). All keys (`~Copyable` zeroing `SecretBox` buffers), SQLCipher storage, sync, Touch ID `LAContext`, and SSH signing run inside a nested `SMAppService` Mach Agent (`OpenVault.app/Contents/Helpers/OpenVaultCore.app`) exposing isolated `core-ui` and `core-ssh` endpoints. Locking or quitting tears down the agent (`_exit(0)`) so macOS reclaims its memory pages directly.
- **Compile-Time `@CoreRPC` IPC & Shared `VaultSSHWire`**: Typed binary-plist (`OVRP`) Mach RPC generated at compile time with automatic biometric cancellation, pre-decode frame caps, rate-limited secret reveal, and a shared zero-key OpenSSH agent wire engine powering the independent `OpenVaultSSHBridge` LaunchAgent.
- **Zero-SQLCipher Anti-Rollback AutoFill (`.ovsnap v2` + `recents.ovrec` + ECIES Inbox)**: `OpenVaultAutoFill.appex` links only `VaultAutoFillEngine`, `VaultUI`, and `VaultPrimitives` (zero SQLCipher, zero network entitlements). It streams paged AES-256-GCM `.ovsnap v2` snapshots pinned to a Keychain `minGeneration` floor, updates `recents.ovrec` independently, indexes domains/passkeys with HKDF-scoped blind tokens for O(1) discovery, and writes back passkey/password changes through P-256 ECIES `AutoFillEventInbox`.
- **Encrypted SQLCipher FTS5 Full-Field Search**: SQLCipher 4.17.0 WAL engine (`cipher_compatibility = 4`, `synchronous = FULL`, `secure_delete = ON`) with dual-path trigram FTS5 BM25 + `cipher_search_meta` search and strict field allowlisting (passwords, TOTP seeds, private keys, hidden fields, and reprompt-protected notes are never indexed).
- **Multi-Threaded NEON Argon2id & Hardened Crypto**: `CArgon2` compiled with `pthreads` lane parallelism and Apple Silicon NEON vectorization, Darwin `timingsafe_bcmp`, PKCS#7 slack erasure, and CoW-safe secret handling.
- **First-Class Homelab Networking**: Per-account custom Root CA and SPKI certificate pinning, mTLS PKCS#12 client certificates, custom HTTP headers (e.g., Cloudflare Access), split-origin `notificationsURL` / `iconsURL`, and opt-in SSRF-filtered website icons.
- **Incremental SignalR Sync & Fail-Closed 3-Way Merge**: `/negotiate` + MessagePack/JSON WebSocket push with 300 ms entity coalescing and `GET /api/ciphers/{id}` incremental pulls, dependency-aware offline outbox, and fail-closed field-level 3-way conflict resolution.
- **Full Bitwarden Protocol Parity**: `CipherEnvelope` supporting legacy and modern encryption types (`0`/`1`/`2`/`3`/`4`/`5`/`6` + v2/v3 COSE Encrypt0 seam), organizations and collections (RSA-2048 OAEP), per-item cipher keys, file attachments, Bitwarden Send, WebAuthn Level 3 Passkeys (`BE`/`BS`/`ED`, ES256/EdDSA/RS256, `prf`), UTS #46 IDNA Public Suffix List + linear-time Thompson NFA/DFA regex URI matching, equivalent domains, and rich vault transfer (Bitwarden JSON/Encrypted JSON/CSV, Apple/FIDO2 CXF, KeePass `.kdbx`, 1Password `.1pux` with passkeys, and browser CSV).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full 6-module dependency graph, process isolation model, and security invariants.

## Build & Test

### Prerequisites

- macOS 26.0+ with Xcode 26+ (Swift 6.2)
- `xcodegen` (`brew install xcodegen`)
- An Apple Developer Team ID for signed macOS/iOS builds (Data Protection Keychain, App Groups, `SMAppService` Mach Agent, and system AutoFill/Passkeys)

### Run the Full Swift Testing Suite

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test
```

### Verify Static Security Boundaries

```sh
./Scripts/verify-security-boundaries.sh
```

To inspect a built macOS `.app` bundle's live signed entitlements, nested `OpenVaultCore.app` helper, embedded provisioning profile, and rendered LaunchAgent plists:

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
# OPENVAULT_MACOS_CORE_PROFILE=...
# OPENVAULT_MACOS_DEVID_APP_PROFILE=...
# OPENVAULT_MACOS_DEVID_AUTOFILL_PROFILE=...
# OPENVAULT_MACOS_DEVID_CORE_PROFILE=...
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

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultPrimitives/Resources/README.md).
