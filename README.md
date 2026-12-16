# OpenVault

OpenVault is a native Swift 6.2 personal client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden E2EE client protocol directly without embedding the Bitwarden SDK and relies on a single external SwiftPM dependency ([GRDB.swift](https://github.com/groue/GRDB.swift) over Apple's system `libsqlite3`).

## Architecture & Capabilities (V9)

- **4-module clean topology.** `CArgon2` (vendored upstream reference C) -> `VaultBase` (strictly zero-I/O crypto, FIDO2, generators, protocol DTOs, unified `VaultItemIndex`) -> `VaultCore` (GRDB `VaultDatabase`, shared Data Protection Keychain, `VaultCrypto`, streaming `HTTPTransport`, single-entry serialized `VaultEngine`, direct-network `AutoFillEngine`, minimal write-only X25519 `HeadlessEventQueue`) -> `VaultSSHAgent` (macOS-only pure CryptoKit) & `VaultUI` (merged DesignSystem + true Store-First `VaultStore`).
- **Single personal account · serialized `VaultEngine` with GRDB storage.** Single monotonic `epoch` and async FIFO serial barrier prevent sync-vs-CRUD clobbering. Pre-sync `/api/accounts/revision-date` short-circuits unchanged full syncs. Shared App Group SQLite (`openvault-v9.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, `busyMode = .timeout(5.0)`) closes deterministically on iOS background and `protectedDataWillBecomeUnavailable` to eliminate `0xdead10cc`.
- **Direct-network AutoFill + minimal headless Safari queue (`OpenVaultAutoFill.appex`).** Interactive AutoFill writes (saving/updating passwords, registering passkeys, monotonic `signCount` bumps) call Vaultwarden REST API directly and update GRDB `ciphers` + `item_index` atomically — zero `offline-*` fake rows and zero outbox dead-lettering. Safari headless callbacks (`SupportsConditionalPasskeyRegistration` and `SupportsCredentialUpdate`) stage into a minimal write-only X25519 `HeadlessEventQueue` drained on next unlock.
- **Pure CryptoKit in-process macOS SSH Agent (`VaultSSHAgent`).** Served directly from menu-bar-resident `OpenVault.app` at `~/.openvault/agent.sock` supporting Ed25519 and ECDSA (P-256 / P-384 / P-521) with zero hand-rolled BigInt/RSA code, monotonic `session-bind@openssh.com`, `LOCAL_PEERTOKEN` peer checks, and isolated ephemeral Keychain biometric unwrap when locked.
- **True Store-First OS 26 SwiftUI (`VaultUI`).** Single `@MainActor @Observable VaultStore` owns session phase, projections, filter/sort, single `selectedCipherIDs` invariant, CRUD, unified Copy+Toast, error reporting, and a single Master Password Reprompt pipeline across macOS, iOS, and iPadOS.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full V9 system architecture. Historical design records are preserved under `docs/archive/`.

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

OpenVault uses a single XcodeGen specification (`project.yml`) targeting iOS 26.0 and macOS 26.0:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID> xcodegen generate
```

### Export Verified macOS & iOS Builds

```sh
# macOS local signed build + security boundary check + install into /Applications
./Scripts/export-macos.sh --team <YOUR_TEAM_ID> --install

# macOS Developer ID archive, export, notarization, and stapling
./Scripts/export-macos.sh --developer-id --team <YOUR_TEAM_ID> --notarize-profile <PROFILE>

# iOS / iPadOS signed device build or simulator build
./Scripts/build-ios.sh --destination device --team <YOUR_TEAM_ID> --install
./Scripts/build-ios.sh --destination simulator
```

### Local Vaultwarden Integration Tests

```sh
./Scripts/test-integration.sh
./Scripts/test-integration.sh --ssh-host test-env
```

## License

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultBase/Resources/README.md), and `Sources/CArgon2` vendors unmodified upstream [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) (`20190702`, CC0 / Apache-2.0).
