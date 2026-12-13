# OpenVault Architecture

OpenVault is a native Swift 6.2 client for self-hosted Vaultwarden and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**.

> **Architecture v3 Design & Implementation Record**:
> - [docs/ARCHITECTURE_V3_REDESIGN.md](ARCHITECTURE_V3_REDESIGN.md) — Approved Architecture v3 specification.
> - [docs/ARCHITECTURE_V3_PLAN.md](ARCHITECTURE_V3_PLAN.md) — Phased execution plan (Phases 0–4 implemented & verified).
> - Historical Wave 1 / Option A references: [docs/XPC_TRUST_BOUNDARY_DESIGN.md](XPC_TRUST_BOUNDARY_DESIGN.md) and [docs/SIGNED_ARCHITECTURE_REDESIGN.md](SIGNED_ARCHITECTURE_REDESIGN.md).

## Core Security & Architectural Principles

1. **Zero-Privilege macOS UI & Nested `SMAppService` Mach Agent Core**:
   - `OpenVault.app` is a strictly sandboxed UI shell holding **zero** App Group, **zero** Keychain, and **zero** network entitlements. Its only IPC capability is a single Mach lookup exception for `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ui` (explicitly excluding `core-ssh`).
   - All cryptographic keys (`~Copyable` zeroing `SecretBox` buffers in `VaultKeyring`), private SQLCipher WAL storage, incremental sync, Touch ID `LAContext` prompts, and SSH key signing execute inside the nested background helper `OpenVault.app/Contents/Helpers/OpenVaultCore.app` (`CFBundlePackageType = APPL`, `LSBackgroundOnly = YES`), launched on demand via `SMAppService.agent` (`RunAtLoad = false`, `KeepAlive = false`, `ProcessType = Interactive`).
   - `OpenVaultCore.app` hosts two code-signature-pinned Mach listeners: `core-ui` (pinned to `OpenVault.app` + Team ID) and `core-ssh` (pinned to `OpenVaultSSHBridge` + Team ID). When no accounts remain unlocked and no UI/SSH clients remain active, Core cleanly tears down and calls `_exit(0)` so macOS reclaims all memory pages immediately.
2. **Compile-Time `@CoreRPC` Swift Macro IPC**:
   - `VaultCoreAPIMacros` is a build-time-only Swift compiler plugin (`swift-syntax` is confined strictly to build time and never shipped in app bundles).
   - `@CoreRPC` and `@RPCMethod` synthesize strongly typed `Request`/`Response` enums, protocol `schemaDigest`, `"OVRP"` binary-plist framing, pre-decode 4 MiB frame caps, `.secretReveal` rate limiting, single dying-PID retries for idempotent RPCs, and automatic biometric cancellation (`withTaskCancellationHandler`).
   - All IPC payloads are redacted by construction (`CipherSummary`, `CipherDetailView`, `CipherEditDraft`, tri-state `CipherPatch`); `PlaintextCipher` never crosses `VaultCoreServicing` or XPC boundaries.
3. **Per-Account State Machine & Encrypted SQLCipher FTS5**:
   - `VaultHub` routes account operations to isolated per-account `AccountSessionActor` finite state machines (`SignedOut -> Locked <-> Unlocking -> Unlocked -> Locking`) guarded by monotonic `sessionEpoch` checks across every `await` boundary. Heavy KDF, attachment streaming, and bulk import tasks run on a dedicated non-cooperative compute pool.
   - Private SQLCipher 4.17.0 storage runs with raw hex keys (`x'<64-hex>'`), `PRAGMA cipher_compatibility = 4`, `synchronous = FULL`, `secure_delete = ON`, a single-writer + bounded WAL read pool, and iOS backup exclusion (`isExcludedFromBackup = true`).
   - Encrypted full-field search pairs a trigram FTS5 index (`cipher_fts`) with `cipher_search_meta` for dual-path BM25 queries (`< 5 ms` at 20,000 items) while enforcing a strict allowlist that never indexes passwords, TOTP seeds, private keys, full card numbers/CVVs, sensitive IDs, hidden custom fields, or `reprompt != 0` notes.
4. **Zero-SQLCipher Anti-Rollback AutoFill & ECIES Write-Back**:
   - `OpenVaultAutoFill.appex` (macOS & iOS) carries **zero SQLCipher** and **zero network** entitlements.
   - Core publishes paged AES-256-GCM `.ovsnap v2` snapshots via a per-account single-flight streaming publisher, pinning each account's `minGeneration` in shared Keychain (`AutoFillControlPlane`) so rollback or truncated files fail closed. Frequently updated usage recency is isolated to a sealed `< 8 KiB` `recents.ovrec` file.
   - `VaultReader` discovers credentials and checks `excludeCredentials` in O(1) via HKDF-scoped blind tokens and streams search/Text-to-Insert pages with bounded memory (`< 25 MB` peak RAM on 20,000-item vaults). Passkey assertions and new password saves are encrypted under P-256 ECIES into `AutoFillEventInbox` and drained crash-safely by Core.
5. **Independent `OpenVaultSSHBridge` LaunchAgent**:
   - `OpenVaultSSHBridge` is a minimal, zero-network, zero-Keychain `SMAppService` LaunchAgent (`RunAtLoad = true`, zero `MachServices`) linked only against `VaultCoreAPI` (`VaultSSHWire`) and `VaultPrimitives`.
   - It serves `~/.bitwarden-ssh-agent.sock` directly from Core's public-key `identities.bin` projection, verifies `session-bind@openssh.com` signatures and peer code signatures (`SecCode`), and connects on demand to `OpenVaultCore.app`'s `core-ssh` Mach service for Core-owned Touch ID signing even when `OpenVault.app` is quit.

## 6-Module Security-Boundary Dependency Graph

OpenVault converges all domain and UI logic into **6 SwiftPM libraries** plus **1 build-time macro plugin**, aligned to **iOS 26.0 / macOS 26.0**:

```text
                         ┌───────────────────────┐
                         │        CArgon2        │  Internal C Argon2id (pthreads + NEON)
                         └───────────┬───────────┘
                                     ▼
                         ┌───────────────────────┐
                         │    VaultPrimitives    │  Pure Crypto, Fido2, Generators, Protocol
                         │ (zero I/O, no SQLite) │  CipherEnvelope, PSL, Linear-Time Regex
                         └─────┬───────────┬─────┘
                               │           │
              ┌────────────────┘           └────────────────┐
              ▼                                             ▼
┌───────────────────────────┐                 ┌───────────────────────────┐
│       VaultCoreAPI        │◄─(build-time)── │    VaultCoreAPIMacros     │
│ @CoreRPC, OVRP, SSHWire   │                 │  swift-syntax macro plugin│
└─────┬───────────────┬─────┘                 └───────────────────────────┘
      │               │
      │               ├───────────────────────┐
      │               ▼                       ▼
      │   ┌───────────────────────┐   ┌───────────────────────┐
      │   │        VaultUI        │   │  VaultAutoFillEngine  │  Zero-SQLCipher Keyring,
      │   │ DesignSystem, VMs,    │   │ SecurityBridge,       │  .ovsnap v2, recents.ovrec,
      │   │ SharedUI, Resources   │   │ VaultReader           │  ECIES Inbox, Keychain
      │   └───────────────────────┘   └───────────┬───────────┘
      │                                           │
      └─────────────────────┬─────────────────────┘
                            ▼
              ┌───────────────────────────┐
              │         VaultCore         │  Privileged Domain Engine:
              │  SQLCipher + FTS5, Sync,  │  VaultHub + AccountSessionActor,
              │  Network, SignalR, Audit, │  Homelab TLS/mTLS, Transfer,
              │  Transfer, SSHAgentCore   │  ASCredentialIdentityPublisher
              └───────────────────────────┘
```

### Module Responsibilities

| Module | Dependencies | Security Role & Key Contents |
| :--- | :--- | :--- |
| **`CArgon2`** | None | RFC 9106 Argon2id C engine compiled with `OPENVAULT_ARGON2_PTHREADS=1` and Apple Silicon NEON vectorization. |
| **`VaultPrimitives`** | `CArgon2` | Pure value-type foundation with zero filesystem/network/SQLCipher dependencies: `SecretBox` (`~Copyable` zeroing buffers), `SymmetricCrypto`, `RSACrypto`, `CipherEnvelope` (legacy & modern Bitwarden encryption types), `PublicSuffixList` (UTS #46 IDNA compiled trie), linear-time Thompson NFA/DFA regex matcher, `Fido2` WebAuthn L3 (ES256/EdDSA/RS256, `prf`), `PasswordGenerator` / `PassphraseGenerator` / `UsernameGenerator` / `TOTP`, and canonical wire + redacted boundary DTOs. |
| **`VaultCoreAPIMacros`** | `swift-syntax` (build-time only) | Compiler plugin expanding `@CoreRPC` and `@RPCMethod` into typed XPC request/response enums, clients, dispatchers, and protocol schema digests. |
| **`VaultCoreAPI`** | `VaultPrimitives`, `VaultCoreAPIMacros` | Redacted `VaultCoreServicing` protocol, `VaultCoreUIService` & `VaultCoreSSHService` `@CoreRPC` contracts, `"OVRP"` binary-plist wire codec, `VaultCoreError`, and shared `VaultSSHWire` (OpenSSH agent framing, `session-bind` verification, `SSHPeerIdentity`, non-blocking `AsyncUnixSocket`). |
| **`VaultAutoFillEngine`** | `VaultPrimitives` | Least-privilege security substrate with **zero SQLCipher** and **zero network**: multi-account `VaultKeyring`, Data Protection `KeychainBackend`, `AutoFillControlPlane` (anti-rollback `minGeneration` & biometric leases), `.ovsnap v2` `AutoFillSnapshotStore`, `recents.ovrec`, P-256 ECIES `AutoFillEventInbox`, and streaming `VaultReader`. |
| **`VaultCore`** | `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `SQLCipher` | Privileged domain engine: `VaultHub` + per-account `AccountSessionActor` FSM, SQLCipher 4.17.0 WAL `VaultDatabase` + trigram FTS5 search, `BitwardenAPIClient` + `AuthMiddleware` + Homelab TLS/mTLS/custom headers, `SignalRClient` + `RealtimePushCoordinator`, `SyncEngine` (incremental sync, dependency-aware outbox, fail-closed 3-way merge, `ASCredentialIdentityPublisher`), `VaultTransfer` (Bitwarden JSON/Encrypted/CSV, CXF, `.kdbx`, `.1pux`), `VaultAudit`, and `SSHAgentCore`. |
| **`VaultUI`** | `VaultPrimitives`, `VaultCoreAPI` | Zero-privilege presentation layer unifying design tokens (`VaultTokens`, `GlassResolution`, `OTPRingMath`, `PasswordStrengthStyle`, `VaultMotion`), `@MainActor @Observable` view models, canonical cross-platform SwiftUI screens (`SettingsScreen`, `ItemEditSheet`, `ItemDetailScreen`, `SyncStatusScreen`, `TransferScreen`, `AuditScreen`, `CodesScreen`, `GeneratorScreen`, `SendWorkspaceScreen`), and the merged `OpenVault_VaultUI` localization catalog (`en` & `zh-Hans`). |

## Platform Targets & Trust Boundaries (`Config/project.yml`)

| Target | Bundle / Type | Linked Products | Entitlements & Trust Boundary |
| :--- | :--- | :--- | :--- |
| **`OpenVault`** (macOS) | `OpenVault.app` (`application`) | `VaultUI`, `VaultCoreAPI`, `VaultPrimitives` | App Sandbox + user-selected files + single `core-ui` Mach lookup. **No** App Group, **no** Keychain, **no** network, **no** `core-ssh`, **no** `VaultCore` or `SQLCipher`. Embeds `OpenVaultCore.app`, `OpenVaultAutoFill.appex`, `OpenVaultSSHBridge`, and rendered LaunchAgent plists. |
| **`OpenVaultCore`** (macOS) | `OpenVault.app/Contents/Helpers/OpenVaultCore.app` (`application`, `LSBackgroundOnly=YES`) | `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | App Sandbox, network client, Data Protection Keychain (private + shared), App Group. Serves `core-ui` and `core-ssh` Mach endpoints on demand via `SMAppService.agent`. No home-directory socket exception. |
| **`OpenVaultSSHBridge`** (macOS) | `OpenVault.app/Contents/MacOS/OpenVaultSSHBridge` (`tool`) | `VaultCoreAPI`, `VaultPrimitives` | App Sandbox, App Group, home-relative socket exception (`~/.bitwarden-ssh-agent.sock`), `core-ssh` Mach lookup. **No** network, **no** Keychain, **no** `VaultCore`/`VaultAutoFillEngine`/`VaultUI`/`SQLCipher`, **zero** `MachServices`. |
| **`OpenVaultAutoFill-macOS` / `-iOS`** | `OpenVaultAutoFill.appex` (`app-extension`) | `VaultAutoFillEngine`, `VaultUI`, `VaultPrimitives` | App Group + shared Data Protection Keychain. **Zero** network entitlements, **zero** `VaultCore`, **zero** `SQLCipher`. |
| **`OpenVault-iOS`** | `OpenVault.app` (`application`, iOS/iPadOS) | `VaultUI`, `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | In-process `VaultCore` with iOS background SQLCipher suspension, backup-excluded private DB, App Group + Data Protection Keychain, and embedded `OpenVaultAutoFill.appex`. |

## Automated Boundary & Release Verification

- **Static & Live Bundle Guard (`Scripts/verify-security-boundaries.sh`)**: Verifies macOS UI entitlement allowlisting, absence of `PlaintextCipher` across IPC surfaces, zero-SQLCipher AutoFill targets, `OpenVaultSSHBridge` isolation, `OpenVaultCore.app` LaunchAgent templates, SQLCipher V1 schema hygiene, and (with `--app`) live `codesign` entitlements, embedded provisioning profiles, and rendered LaunchAgent plists.
- **Distribution Pipelines**:
  - `Scripts/export-macos.sh` supports both fast local signed builds (`--install`) and Developer ID distribution (`--developer-id`, `--notarize-profile`) via `xcodebuild archive` + `-exportArchive` + `notarytool` + `stapler`.
  - `Scripts/build-ios.sh` supports Simulator builds, connected-device installs via `xcrun devicectl`, and distributable `.ipa` exports (`--ipa --export-method app-store-connect|development|ad-hoc`).
- **4-Gate Verification**:
  1. SwiftPM unit, macro expansion (`VaultCoreAPIMacrosTests`), and unified UI (`VaultUITests`, `VaultDesignSystemTests`, `VaultViewModelsTests`) suites.
  2. Bitwarden/Vaultwarden protocol interoperability golden vector tests.
  3. Live Vaultwarden integration (`Scripts/test-integration.sh`) and dual-platform UI regression (`Scripts/test-ui-regression.sh`).
  4. Scale, memory (`< 25 MB` AutoFill RAM), latency (`< 5 ms` FTS5), and crash/concurrency fault-injection verification.
