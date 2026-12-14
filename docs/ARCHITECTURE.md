# OpenVault Architecture

OpenVault is a native Swift 6.2 client for self-hosted Vaultwarden and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**.

> **Scope:** This overview describes the v4 implementation and its design goals, not a release verification report. See the [v4 design record](ARCHITECTURE_V4_REDESIGN.md) for the original decisions.
>
> **Proposed next architecture:** [v5 design and invariants](ARCHITECTURE_V5.md) · [Delivery plan, baseline observations and acceptance gates](V5_DELIVERY.md). The proposal does not change runtime behavior.

## Core Security & Architectural Principles

1. **Unified Isomorphic 2-Product Topology (macOS & iOS)**:
   - Both macOS and iOS ship exactly two targets: **`OpenVault.app`** (thin UI shell + in-process `VaultCore`) and **`OpenVaultAutoFill.appex`** (zero-SQLCipher, zero-network AutoFill extension).
   - **Zero** `com.apple.security.temporary-exception.*` entitlements and **2 Apple Developer App IDs** (`dev.moooyo.openvault` and `dev.moooyo.openvault.autofill`), ensuring full compliance with Development, Developer ID + Notarization, TestFlight, iOS App Store, and Mac App Store distribution.
   - Thin UI shell views and platform bridges import **only** `VaultCoreAPI` and `VaultUI` (never `VaultCore`), enforced statically by `Scripts/verify-security-boundaries.sh`. Only composition roots (`IOSCompositionRoot.swift`, `MacCompositionRoot.swift`) and the macOS SSH approval presenter wire concrete `VaultCore` types.
   - All `VaultCoreServicing` payloads are redacted by construction (`CipherSummary`, `CipherDetailView`, `CipherEditDraft`, tri-state `CipherPatch`, redacted `HomelabNetworkConfig`); `PlaintextCipher` never crosses the UI boundary.
2. **Per-Account `VaultHub` + `AccountEngine` Isolation**:
   - `VaultHub` (`VaultContainer`) is a lock-free `OSAllocatedUnfairLock`-backed router that dispatches single-account operations directly to isolated per-account **`AccountEngine`** actors.
   - Each `AccountEngine` owns its own `AccountSessionActor` FSM (`SignedOut -> Locked <-> Unlocking -> Unlocked -> Locking` guarded by monotonic `sessionEpoch`), `VaultMutationCoordinator`, `ProjectionCoordinator`, `SyncEngine`, `BitwardenAPIClient`, `WebsiteIconFetcher`, SignalR push loop, and `VaultSearchIndexDatabase`. Heavy operations on Account A never block unlock, search, or detail reads on Account B.
   - Heavy KDF, attachment streaming, and bulk transfer tasks run on a dedicated non-cooperative compute pool.
3. **Hardened SQLCipher Storage & Zero-Secret Full-Field CJK Search**:
   - Private SQLCipher 4.17.0 storage runs with raw hex keys (`x'<64-hex>'`), `PRAGMA cipher_compatibility = 4`, `synchronous = FULL`, `secure_delete = ON`, a single-writer main DB connection (no unused WAL reader pool), and iOS backup exclusion (`isExcludedFromBackup = true`).
   - All OAuth refresh tokens, remembered-device 2FA tokens, sensitive Homelab HTTP header values (e.g., Cloudflare Access tokens), and mTLS PKCS#12 credentials live strictly in Core's process-private Data Protection Keychain (`OpenVaultPrivateKeychainAccessGroup`), never in SQLCipher or the shared AutoFill Keychain access group.
   - Per-account `VaultSearchIndexDatabase` (encrypted with `HKDF(UserKey)`) uses `BEGIN DEFERRED` read-snapshot transactions, non-blocking async teardown, and a zero-secret `decryptSearchDocument` path that never decrypts passwords, TOTP seeds, private keys, full card numbers/CVVs, hidden custom fields, or `reprompt != 0` notes. Queries combine trigram FTS5 BM25 with full-field 1–2 character CJK matching.
4. **Zero-SQLCipher AutoFill v3 (`.ovsnap v3` Base + Delta, Multi-Account, Race-Free ECIES Inbox)**:
   - `OpenVaultAutoFill.appex` (macOS & iOS) carries **zero SQLCipher** and **zero network** entitlements.
   - Core publishes paged AES-256-GCM `.ovsnap v3` base snapshots plus append-only encrypted `.ovdel` delta segments (per-delta HKDF subkeys, 72-byte AAD headers, Keychain `minGeneration` anti-rollback, compaction at 64 deltas or 25% churn, and 2-generation lock-free GC), eliminating full-vault rewrites on single edits and supporting equivalent-domain matching (`EquivalentDomainMatcher`).
   - Multi-account `LockFreeAutoFillLease` resolves QuickType targets via cryptographic v4 `CredentialRecordIdentifier` SHA-256 binding tags without leaking plaintext `accountID` into `ASCredentialIdentityStore`; per-account published identities persist in SQLCipher V8 (`published_credential_identities`) so cold-launch sync never wipes secondary accounts.
   - Passkey assertions, newly created passkeys, and saved logins write back through unique-UUID P-256 ECIES `AutoFillEventInbox` files (eliminating lost-update races), cached in-session by `VaultReader`, registered immediately with QuickType, and drained in the background via `DispatchSource` on macOS (`MacInboxDirectoryWatcher`) and `BGProcessingTask` (`$(PRODUCT_BUNDLE_IDENTIFIER).inbox-sync`) on iOS.
5. **In-Process Sandbox macOS SSH Agent**:
   - `SSHAgentServer` runs inside `OpenVault.app` listening on a sandbox-native Unix socket (`~/Library/Containers/<bundleID>/Data/ssh/agent.sock`, well under Darwin's 104-byte `sun_path` limit).
   - Remains resident across window closes via `MenuBarExtra` and optional MAS-compliant `SMAppService.mainApp` Login Item, verifies `session-bind@openssh.com` and peer code signatures (`SecCode`), and presents non-activating Liquid Glass approval prompts with anti-clickjacking cooldowns.
6. **Audited Upstream Cryptography & Unified Command Outbox**:
   - `CArgon2` vendors unmodified upstream `phc-winner-argon2` (`20190702`, `pthreads` + Apple Silicon NEON) with a 64 MiB extension memory ceiling (`KDF.extensionSafeMaximumMemoryKiB`).
   - Full Bitwarden protocol parity including Type 7 `COSE_Encrypt0` (`XChaCha20-Poly1305` / `COSE_Key`), spec-aligned WebAuthn L3 / CTAP2 SHA-256 `prf`, read-only/upgrade-only guards for legacy 32-byte keys, and a Unified Command Outbox supporting offline create/update/delete/trash/restore/archive/unarchive/collections/sends with opposite-axis cancellation and topological flush.

## 5-Library Module Dependency Graph

OpenVault organizes all domain and UI logic into **5 SwiftPM libraries** plus **1 internal C target**, targeting **iOS 26.0 / macOS 26.0** with zero compiler macro plugins and zero `swift-syntax` dependency:

```text
                         ┌───────────────────────┐
                         │        CArgon2        │  Vendored upstream phc-winner-argon2
                         └───────────┬───────────┘  (20190702, pthreads + NEON)
                                     ▼
                         ┌───────────────────────┐
                         │    VaultPrimitives    │  Pure Crypto, Fido2, Generators, Protocol
                         │ (zero I/O, no SQLite) │  CipherEnvelope (incl. COSE Type 7), PSL,
                         └─────┬───────────┬─────┘  Linear-Time Regex, EquivalentDomainMatcher
                               │           │
              ┌────────────────┘           └────────────────┐
              ▼                                             ▼
┌───────────────────────────┐                 ┌───────────────────────────┐
│       VaultCoreAPI        │                 │    VaultAutoFillEngine    │
│  Redacted Service Contract│                 │  Zero-SQLCipher Keyring,  │
│  Models, Errors, Patches  │                 │  .ovsnap v3 Base+Delta,   │
└─────┬───────────────┬─────┘                 │  Multi-Account Lease,     │
      │               │                       │  ECIES Inbox, VaultReader │
      ▼               │                       └─────────────┬─────────────┘
┌───────────────┐     │                                     │
│    VaultUI    │     └──────────────────┬──────────────────┘
│ DesignSystem, │                        ▼
│ VMs, SharedUI │          ┌───────────────────────────┐
└───────────────┘          │         VaultCore         │  Privileged Domain Engine:
                           │  VaultHub, AccountEngine, │  SQLCipher WAL, Zero-Secret CJK
                           │  Unified Outbox, SignalR, │  Search, Homelab TLS/mTLS/Headers,
                           │  Transfer, Audit, SSHAgent│  ASCredentialIdentityPublisher
                           └───────────────────────────┘
```

### Module Responsibilities

| Module | Dependencies | Security Role & Key Contents |
| :--- | :--- | :--- |
| **`CArgon2`** | None | Unmodified upstream `phc-winner-argon2` (`20190702`) compiled with `pthreads` lane parallelism and Apple Silicon NEON vectorization. |
| **`VaultPrimitives`** | `CArgon2` | Pure value-type foundation with zero filesystem/network/SQLCipher dependencies: `SecretBox` (`~Copyable` zeroing buffers), `SymmetricCrypto`, `RSACrypto`, `CipherEnvelope` (Types `0`–`6` + Type `7` `COSE_Encrypt0` XChaCha20-Poly1305 / `COSE_Key`), `PublicSuffixList` (UTS #46 IDNA compiled trie), `EquivalentDomainMatcher`, linear-time Thompson NFA/DFA regex matcher, `Fido2` WebAuthn L3 (ES256/EdDSA/RS256, CTAP2 SHA-256 `prf`), `PasswordGenerator` / `PassphraseGenerator` / `UsernameGenerator` / `TOTP`, and canonical wire + redacted boundary DTOs. |
| **`VaultCoreAPI`** | `VaultPrimitives` | Redacted `VaultCoreServicing` protocol family (`VaultAuthServicing`, `VaultCipherServicing`, `VaultFolderServicing`, `VaultSyncServicing`, `VaultToolsServicing`, `VaultSSHServicing`), `HomelabNetworkConfig` / `HomelabNetworkConfigPatch`, `CipherSummary` / `CipherDetailView` / `CipherEditDraft` / `CipherPatch`, and `VaultCoreError`. |
| **`VaultAutoFillEngine`** | `VaultPrimitives` | Least-privilege security substrate with **zero SQLCipher** and **zero network**: multi-account `VaultKeyring`, Data Protection `KeychainBridge`, Core-private `SessionTokenStoring` (`KeychainSessionTokenStore` with `HomelabSecretBundle`), multi-account `LockFreeAutoFillLease` & 4-slot `ConditionalPasskeyUpgradeTicketStore`, `.ovsnap v3` Base + Delta `AutoFillSnapshotStore`, `recents.ovrec`, race-free unique-UUID P-256 ECIES `AutoFillEventInbox`, and streaming `VaultReader`. |
| **`VaultCore`** | `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `SQLCipher` | Privileged domain engine: `VaultHub` (`VaultContainer`) + per-account `AccountEngine` actors, `AccountSessionActor` FSM, SQLCipher 4.17.0 single-writer `VaultDatabase`, per-account `UserKey`-encrypted `VaultSearchIndexDatabase` (trigram + CJK zero-secret indexing), `BitwardenAPIClient` + `AuthMiddleware` + per-account Homelab TLS/mTLS/CA/SPKI/custom headers, `SignalRClient` + `RealtimePushCoordinator`, `SyncEngine` (incremental sync, Unified Command Outbox, fail-closed 3-way merge, DB-hydrated `MultiAccountIdentityCoordinator`), `VaultTransfer`, `VaultAudit`, and in-process `SSHAgentServer`. |
| **`VaultUI`** | `VaultPrimitives`, `VaultCoreAPI` | Zero-privilege presentation layer unifying design tokens (`VaultTokens`, `GlassResolution`, `OTPRingMath`, `PasswordStrengthStyle`, `VaultMotion`), `@MainActor @Observable` view models (with opt-in `showWebsiteIcons = false` default), canonical cross-platform SwiftUI screens (`LoginScreen`, `SettingsScreen`, `HomelabNetworkSheet`, `ItemEditSheet`, `ItemDetailScreen`, `SyncStatusScreen`, `TransferScreen`, `AuditScreen`, `CodesScreen`, `GeneratorScreen`, `SendWorkspaceScreen`), and the merged `OpenVault_VaultUI` localization catalog (`en` & `zh-Hans`). |

## Platform Targets & Trust Boundaries (`Config/project.yml`)

| Target | Bundle / Type | Linked Products | Entitlements & Trust Boundary |
| :--- | :--- | :--- | :--- |
| **`OpenVault`** (macOS) | `OpenVault.app` (`application`) | `VaultUI`, `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | App Sandbox, network client, user-selected files + app-scope bookmarks, App Group, Data Protection Keychain (process-private + shared). **Zero** `temporary-exception.*` entitlements. Runs `VaultHub` and sandbox-native `SSHAgentServer` in-process; embeds `OpenVaultAutoFill.appex`. |
| **`OpenVault-iOS`** (iOS / iPadOS) | `OpenVault.app` (`application`) | `VaultUI`, `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | In-process `VaultHub` with iOS background SQLCipher suspension, backup-excluded private DB, `BGProcessingTask` inbox drain, App Group, Data Protection Keychain (process-private + shared), and embedded `OpenVaultAutoFill.appex`. |
| **`OpenVaultAutoFill-macOS` / `-iOS`** | `OpenVaultAutoFill.appex` (`app-extension`) | `VaultAutoFillEngine`, `VaultUI`, `VaultPrimitives` | App Group + shared Data Protection Keychain only. **Zero** network entitlements, **zero** `VaultCore`, **zero** `SQLCipher`, **zero** access to Core's process-private Keychain access group. |

## Automated Boundary & Release Verification

- **Static & Live Bundle Guard (`Scripts/verify-security-boundaries.sh`)**: Verifies zero `temporary-exception.*` entitlements across all targets, strict macOS host entitlement allowlisting, zero-network / zero-SQLCipher AutoFill extensions, process-private Keychain Info.plist keys, redacted `VaultCoreServicing` (zero `PlaintextCipher`), absence of obsolete v3 XPC/LaunchAgent/macro artifacts and `swift-syntax`, SQLCipher V1/V6 schema hygiene, thin UI shell `import VaultCore` isolation, and (with `--app`) live `codesign` entitlement verification.
- **Distribution Pipelines**:
  - `Scripts/export-macos.sh` supports fast local signed builds (`--install`) and Developer ID distribution (`--developer-id`, `--notarize-profile`) via `xcodebuild archive` + `-exportArchive` + `notarytool` + `stapler`.
  - `Scripts/build-ios.sh` supports Simulator builds, connected-device installs via `xcrun devicectl`, and distributable `.ipa` exports (`--ipa --export-method app-store-connect|development|ad-hoc`).
- **4-Gate Verification**:
  1. Full Swift Testing suite across all 17 test targets (`swift test`), including Deterministic Simulation Testing (`DeterministicSimulationTests`), AutoFill v3 delta/multi-account tests, per-account `AccountEngine` & Unified Outbox tests, Homelab networking tests, and unified UI tests.
  2. Bitwarden/Vaultwarden protocol interoperability golden vector tests (including RFC 9106 Argon2id, WebAuthn L3 PRF, and COSE Type 7).
  3. Live Vaultwarden integration (`Scripts/test-integration.sh`) and dual-platform UI regression (`Scripts/test-ui-regression.sh`).
  4. Scale, memory (`< 25 MB` AutoFill RAM, 64 MiB extension KDF ceiling), latency (`< 5 ms` FTS5/CJK search), and crash/concurrency fault-injection verification.
