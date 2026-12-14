# OpenVault

OpenVault is a native Swift 6.2 client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Highlights (Architecture v4)

- **Unified Isomorphic Topology & Zero-Exception App Store Compliance**: Identical 2-product process model on both macOS and iOS — a sandboxed host application (`OpenVault.app` running `VaultCore` in-process) and a zero-SQLCipher, zero-network AutoFill extension (`OpenVaultAutoFill.appex`). Requires only **2 Apple Developer App IDs** (`dev.moooyo.openvault` and `dev.moooyo.openvault.autofill`) and **zero** `com.apple.security.temporary-exception.*` entitlements, supporting local development, Developer ID + Notarization, TestFlight, iOS App Store, and Mac App Store.
- **5 SwiftPM Libraries + Vendored Upstream `CArgon2`**: Clean dependency graph built around security and domain boundaries — `CArgon2` (unmodified upstream `phc-winner-argon2` `20190702` with `pthreads` + Apple Silicon NEON), `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultCore`, and `VaultUI` — with zero Swift compiler macro plugins and zero `swift-syntax` dependency.
- **Per-Account `VaultHub` + `AccountEngine` Isolation**: Lock-free `VaultHub` routes single-account calls directly to isolated per-account `AccountEngine` actors, each owning its own `AccountSessionActor` FSM, `VaultMutationCoordinator`, `ProjectionCoordinator`, `SyncEngine`, `BitwardenAPIClient`, SignalR loop, and per-account `VaultSearchIndexDatabase` (`HKDF(UserKey)`-encrypted).
- **Zero-Secret Full-Field CJK & Trigram Search**: SQLCipher 4.17.0 WAL engine (`cipher_compatibility = 4`, `synchronous = FULL`, `secure_delete = ON`) paired with a `UserKey`-encrypted per-account search index. `decryptSearchDocument` extracts searchable non-secret fields without ever materializing passwords, TOTP seeds, private keys, CVVs, hidden fields, or reprompt-protected notes, supporting both trigram FTS5 BM25 and 1–2 character CJK full-field matching.
- **AutoFill v3 (`.ovsnap v3` Base + Delta, Multi-Account QuickType, Race-Free ECIES Inbox)**: `OpenVaultAutoFill.appex` links only `VaultAutoFillEngine`, `VaultUI`, and `VaultPrimitives` (zero SQLCipher, zero network). Core publishes incremental AES-256-GCM delta segments (`.ovdel`) on top of paged base snapshots (`.ovsnap v3`) with Keychain `minGeneration` anti-rollback, multi-account `LockFreeAutoFillLease` cryptographic target resolution, DB-hydrated multi-account `ASCredentialIdentityStore` publishing, equivalent-domain matching, and unique-UUID P-256 ECIES `AutoFillEventInbox` write-back drained via `DispatchSource` on macOS and `BGProcessingTask` on iOS.
- **In-Process Sandbox macOS SSH Agent**: `SSHAgentServer` runs inside `OpenVault.app` on a sandbox-native Unix socket (`~/Library/Containers/<bundleID>/Data/ssh/agent.sock`), resident across window closes via `MenuBarExtra` and optional `SMAppService.mainApp` Login Item, with full peer code-signature inspection (`SecCode`), `session-bind@openssh.com` verification, and non-activating Liquid Glass approval prompts.
- **First-Class Homelab Networking & Opt-In Privacy**: Per-account custom Root CA DER certificates, SPKI SHA-256 certificate pinning, mTLS PKCS#12 client certificates, custom HTTP headers (e.g., Cloudflare Access service tokens stored strictly in Core-private Keychain), split-origin `notificationsURL` / `iconsURL`, and opt-in (`false` by default) SSRF-filtered website icons.
- **Unified Command Outbox & Incremental SignalR Sync**: `/negotiate` + MessagePack/JSON WebSocket push with 300 ms entity coalescing, `GET /api/ciphers/{id}` incremental pulls, topological offline outbox covering create/update/delete/trash/restore/archive/unarchive/collections/sends with opposite-axis cancellation, and fail-closed field-level 3-way conflict resolution.
- **Full Bitwarden Protocol Parity**: `CipherEnvelope` supporting legacy and modern encryption types (`0`/`1`/`2`/`3`/`4`/`5`/`6` + Type 7 `COSE_Encrypt0` XChaCha20-Poly1305 / `COSE_Key`), organizations & collections (RSA-2048 OAEP), per-item cipher keys, file attachments, Bitwarden Send, WebAuthn Level 3 Passkeys (`BE`/`BS`/`ED`, ES256/EdDSA/RS256, spec-compliant SHA-256 `prf` with CTAP2 HMAC-Secret salt framing), UTS #46 IDNA Public Suffix List + linear-time Thompson NFA/DFA regex URI matching, equivalent domains, and rich vault transfer (Bitwarden JSON/Encrypted JSON/CSV, Apple/FIDO2 CXF, KeePass `.kdbx`, 1Password `.1pux` with passkeys, and browser CSV).

See the [v4 architecture overview](docs/ARCHITECTURE.md) for the module graph and runtime topology. The [proposed v5 architecture](docs/ARCHITECTURE_V5.md) and [delivery plan](docs/V5_DELIVERY.md) document known limitations, design decisions, and acceptance criteria; they are not shipped features.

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
