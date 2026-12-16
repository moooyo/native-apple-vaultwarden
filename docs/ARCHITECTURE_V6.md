# OpenVault V6 Architecture Blueprint (Personal-First) — Delivered

> **Status (2026-12-17):** Phases 0 through 6 are complete and merged on `main`. See [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for the live architecture overview.

This document defines the target **V6** architecture for OpenVault — a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0** with **zero third-party SwiftPM dependencies**.

OpenVault is an unreleased personal client without enterprise SLA, multi-tenant organization, or App Store compliance constraints. V6 is a **clean-cut redesign** (zero legacy migration or backward-compatibility shims) aimed at eliminating ~25–30% structural overhead while fixing real personal-use gaps: offline editing, real-time cross-device sync, homelab-friendly networking, resilient AutoFill passkeys, an independent macOS SSH Agent, and true OS 26 native capabilities.

---

## 1. Design Principles & Non-Goals

- **Zero third-party SwiftPM dependencies:** Keep the supply chain auditable by relying on Apple system frameworks (`CryptoKit`, `Security`, `AuthenticationServices`, `LocalAuthentication`, `Network`, `VisionKit`, `AppIntents`, `WidgetKit`, `ServiceManagement`, system `libsqlite3`) plus vendored upstream `phc-winner-argon2` (`CArgon2` with ARM64 NEON).
- **Clean cut — zero legacy compatibility:** Drop `VaultFileStore` JSON caches, `OVS2` snapshots, and `.ovbox` inbox files outright. A fresh sync from Vaultwarden rebuilds the local SQLite database.
- **Structural lifetime over manual generation counters:** Unlocking instantiates a scoped `UnlockedVault` actor owning a `~Copyable UserKey` and a structured `TaskGroup`. Locking cancels the task group and releases the instance, eliminating actor reentrancy TOCTOU bugs and manual `UInt64` generation plumbing.
- **At most three cipher representations:** Never introduce intermediate bridge DTOs or double-encoded JSON blobs.
- **Personal vault only:** Organizations, collections, and emergency access remain permanently out of scope.

---

## 2. Target Module Topology

```mermaid
flowchart LR
    CArgon2["CArgon2 (ARM64 NEON)"] --> VaultPrimitives
    VaultPrimitives["VaultPrimitives (Pure Zero-I/O)"] --> VaultStorage
    VaultPrimitives --> VaultCore
    VaultStorage["VaultStorage (System libsqlite3)"] --> VaultCore
    VaultStorage --> VaultAutoFillEngine
    VaultStorage --> VaultSSHAgent
    VaultCore --> VaultUI
    VaultDesignSystem["VaultDesignSystem (OS 26 Native)"] --> VaultUI
    VaultDesignSystem --> AutoFillAppex

    VaultCore --> MacApp["OpenVault (macOS)"]
    VaultUI --> MacApp
    VaultSSHAgent --> SSHHelper["OpenVaultSSHAgent.app (SMAppService)"]
    VaultCore --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultUI --> IOSApp
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
```

| Module / Target | Responsibility |
| --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` with ARM64 NEON (`opt.c`), thread-capped to `activeProcessorCount`, dead `encoding.c` and `ov_secure_zero` removed. |
| `VaultPrimitives` | **Strictly zero I/O** (no `Bundle`, `UserDefaults`, or `FileHandle`). Cryptography (`SecretBox`, `~Copyable UserKey`, stateless `SymmetricCrypto`, `KDF`, `SendCryptography` pure chunked transforms, `TOTP`), unified `Span<UInt8>` `Base64Codec`, minimal PKCS#8 DER (~60 LOC; ES256/EdDSA only), full bundled Mozilla `public_suffix_list.dat`, Darwin/ICU IDNA + unified `DomainNormalizer` (formerly `BlindIndex`), FIDO2/CBOR, generators, and the 3 canonical protocol/domain models. |
| `VaultStorage` | ~350-LOC Swift actor wrapping Apple's system `libsqlite3` in the shared App Group container (`journal_mode=DELETE`, short per-op transactions, explicit `close()` on background/lock to eliminate iOS `0xdead10cc`, `.completeUntilFirstUserAuthentication` on E2EE DB). |
| `VaultCore` | `AccountCoordinator` (prelogin, 2FA, v2 `userDecryptionOptions`, multi-account registry, global policy), scoped `UnlockedVault` actor, chunked streaming `HTTPTransport`, simplified single-flight `AuthMiddleware`, Vaultwarden SignalR WebSocket client (`/notifications/hub`), `NWPathMonitor` + offline `Outbox` drainer, homelab LAN/CA/mTLS support, and `SystemCredentialIdentityPublisher`. |
| `VaultAutoFillEngine` | Lean hybrid AutoFill engine + `KeychainBackend` (async off-pool IPC, non-destructive SE rotation). Reads local SQLite `display_index` + O(1) single-row cipher fetch; attempts direct Vaultwarden upload on writes and falls back atomically to SQLite `outbox_mutations`. |
| `VaultSSHAgent` + `OpenVaultSSHAgent.app` | Standalone macOS background helper embedded at `Contents/Helpers/OpenVaultSSHAgent.app` and registered via `SMAppService.agent(plistName:)`. In-memory public-key cache, JIT single-cipher signing (no full GUI unlock), non-blocking `DispatchSource` socket I/O, RSA (`rsa-sha2-256`/`512`) + Ed25519 + ECDSA, `session-bind@openssh.com`, 30s approval deadline, and clamshell password fallback. |
| `VaultDesignSystem` | True OS 26 SwiftUI tokens & components (`.glassEffect`, `GlassEffectContainer`, `.buttonStyle(.glass)`, native `ConcentricRectangle`, semantic macOS colors, dynamic typography). |
| `VaultUI` + `App/` | Store-first `@MainActor @Observable VaultStore` with pure value-type `VaultFilter` (removing redundant `SyncStatusViewModel`, `WorkspaceCommandCoordinator`, and multi-instance `VaultListViewModel`), native `DataScannerViewController` / `PhotosPicker` / `ShareLink`, plus `AppIntents`, Spotlight `IndexedEntity` (non-secret metadata), and `ControlWidget`. |

---

## 3. Canonical Three-Layer Data Model

1. **Wire (`CipherResponse` / `CipherRequest`):** Bitwarden E2EE (`EncString`) payloads stored verbatim in SQLite `ciphers.enc_json` and transmitted over REST/SignalR. Eliminates `CipherPayload`, `CipherRecordInput`, and `AutoFillSnapshotCipher`.
2. **Domain (`PlaintextCipher`):** Mutable decrypted value model produced by stateless JIT decryption with a strongly-typed enum payload (`enum CipherBody { case login(PlaintextLogin), secureNote, card(PlaintextCard), identity(PlaintextIdentity), sshKey(PlaintextSshKey) }`) and exact `revision: RevisionTimestamp?` carried into optimistic-concurrency `PUT` requests.
3. **Index (`VaultItemIndex`):** Single non-secret projection uniting `CipherSummary`, search tokens, normalized domains, and AutoFill/passkey descriptors — persisted per-row as AES-GCM sealed metadata in SQLite `display_index` under `HKDF(UserKey)`.

Auxiliary model consolidation:
- Sends: 6 models -> 3 (`SendResponse`, `SendRequest`, `PlaintextSend` + `SendSummary`).
- KDF: `KdfParameters` everywhere (delete `KdfType`).
- Attachments: single `AttachmentModel` (delete `AttachmentDownloadInfo`).
- Passkey credential IDs: single UUID-first `canonicalCredentialIDBytes(_:)` helper shared by host publishing, SQLite indexing, and AutoFill assertion.

---

## 4. Shared App Group SQLite Schema (`VaultStorage`)

Single SQLite database per App Group container (`openvault.sqlite3`, `0o600`, excluded from iCloud backup, `PRAGMA journal_mode=DELETE`):

| Table | Purpose | Encryption / Security |
| --- | --- | --- |
| `accounts` | Account ID, email, server URLs, `KdfParameters`, `protectedUserKey`, `active`, `lastSyncDate` | Server-wrapped `EncString` user key; OAuth/2FA/homelab secrets stay strictly in host-private Keychain |
| `preferences` | Global `CorePolicySnapshot` JSON | Non-secret policy |
| `ciphers` | `(account_id, cipher_id, type, folder_id, revision, deleted_at, archived_at, enc_json)` | Bitwarden E2EE `EncString` JSON verbatim |
| `folders` | `(account_id, folder_id, revision, enc_name)` | Bitwarden E2EE `EncString` |
| `display_index` | `(account_id, cipher_id, kind_flags, enc_index_blob)` + domain/RP lookup tokens | Sealed per-row with `HKDF(UserKey)` AES-256-GCM; enables O(1) AutoFill lookup with ~1–2 MB peak RAM |
| `local_state` | Recent-use timestamps, E2EE generator history, cached SSH public identities, pending receipts | Generator history E2EE; SSH entries public-only |
| `outbox_mutations` | `(mutation_id, account_id, entity_type, entity_id, op, opened_revision, enc_payload, created_at, attempts, last_error)` | AES-256-GCM sealed; atomic with local `ciphers`/`folders` optimistic writes; drained online by host or AutoFill |

---

## 5. Concurrency, Sync & Homelab Networking

- **`AccountCoordinator` + `UnlockedVault`:** Unlocking derives the master key once (honoring `userDecryptionOptions.masterPasswordUnlock`), opens `UnlockedVault(account, userKey, storage, apiClient)`, and starts its structured `TaskGroup` (SignalR WebSocket listener + `NWPathMonitor` outbox drainer). Locking cancels the group, wipes `UserKey`, closes SQLite handles, and drops `UnlockedVault`.
- **Real-time SignalR sync:** Zero-dependency `URLSessionWebSocketTask` connecting to Vaultwarden's `/notifications/hub`, applying incremental `SyncCipherUpdate`/`Create`/`Delete` and `SyncFolder` pushes immediately, with full-sync reconciliation on reconnect.
- **Offline Outbox & conflict safety:** Host and AutoFill mutations write optimistically to SQLite + `outbox_mutations` in one transaction. `PUT` requests carry `opened_revision`; HTTP `400` (outdated revision) and `409` trigger automatic remote refresh and preserve a local conflict copy rather than silently overwriting another device's edit.
- **Homelab transport:** Chunked `URLSessionDataDelegate` / `URLSessionDownloadTask` streaming (replacing per-byte async loops), exponential backoff on idempotent `502`/`503`/`504`, origin-scoped custom headers, user-configured LAN/`.local`/`.home` attachment hosts, and optional custom CA trust / SPKI pinning / mTLS client certificates.

---

## 6. Hybrid AutoFill & Standalone macOS SSH Agent

- **Hybrid AutoFill (`OpenVaultAutoFill.appex`):**
  - **Read path:** 100% local SQLite `display_index` + single-row `SELECT enc_json FROM ciphers WHERE id = ?`. Zero full-vault deserialization.
  - **Write path:** Holds `com.apple.security.network.client` solely to attempt immediate Vaultwarden upload for new passkeys, saved passwords, `signCount` updates, and RP credential reports (with short timeout), falling back atomically to SQLite `outbox_mutations` when offline.
  - **Biometrics:** Single biometric policy with `LAContext` reuse (no double prompts, no stale persisted `hostUnlocked` flag, non-destructive Secure Enclave rotation, explicit `.userCanceled` vs `.biometryCurrentSet` reporting).
- **Standalone macOS SSH Agent (`OpenVaultSSHAgent.app`):**
  - Embedded helper bundle registered with `SMAppService.agent(plistName:)` — auto-starts at login and survives GUI `Cmd+Q`.
  - Serves `~/.openvault/agent.sock` with non-blocking `DispatchSource` I/O and instant `shutdown(fd, SHUT_RDWR)` teardown.
  - Caches public keys in memory (invalidated on SQLite revision bump) and performs JIT single-cipher biometric unlock & signing without waking the GUI session.
  - Supports Ed25519, NIST ECDSA, and RSA (`rsa-sha2-256`/`512` via `SecKey` respecting RFC 8332 flags), plus `SSH_AGENTC_EXTENSION` (`session-bind@openssh.com`) and `SSH_MSG_USERAUTH_REQUEST` parsing for destination-aware Touch ID prompts, per-`(peer, destination, key)` approval caching, 30s approval deadline enforcement, and clamshell login-password fallback.

---

## 7. V6 Security Invariants (`verify-security-boundaries.sh`)

Updated static and signed-bundle checks for V6:
1. Zero third-party SwiftPM dependencies (`Package.swift` / `Package.resolved` dependency list empty).
2. Zero temporary sandbox exceptions and zero `disable-library-validation` across all entitlements; Hardened Runtime enabled on macOS host, helper, and AutoFill extension.
3. Strict Keychain separation: OAuth refresh tokens, 2FA device tokens, and Homelab HTTP header values remain in host-private Keychain (shared only with AutoFill write client where explicitly scoped, never persisted in SQLite).
4. Zero plaintext secrets or tokens written to SQLite outside Bitwarden `EncString` or AES-256-GCM sealed blobs.
5. `VaultPrimitives` maintains strict zero-I/O imports (no `Bundle.main`, `UserDefaults`, or `FileHandle`), and `VaultDesignSystem` remains zero-dependency.

---

## 8. Execution Roadmap (Phases 0 – 6)

```text
Wave 1: Phase 0 (P0/P1 Stop-the-Bleeding) -> Phase 1 (Pure Primitives + NEON Argon2 + 3-Layer Models)
Wave 2: Phase 2 (System libsqlite3 + Outbox) -> Phase 3 (UnlockedVault + SignalR WS + Homelab HTTP)
Wave 3 (Parallel):
  Track A: Phase 4 (Hybrid AutoFill)
  Track B: Phase 5 (SMAppService Standalone SSH Agent)
  Track C: Phase 6 (Store-First OS 26 UI + AppIntents + Security Gate Refresh)
```

| Phase | Branch | Core Scope | Est. LOC Delta |
| --- | --- | --- | --- |
| **Phase 0** | `fix/v6-phase0-blueprint-and-bugs` | Fix UUID passkey ID decoding, `.ovbox` quarantine, stale-UI `PUT` revision conflict, `.draft` phantom banner, macOS Darwin callback UAF & termination shutdown, Picker `kind` filter + row ID uniqueness, and `.preferredColorScheme` wiring. | ~+180 / -120 |
| **Phase 1** | `refactor/v6-phase1-primitives-models` | ARM64 NEON `CArgon2`, single KDF on sign-in, v2 `userDecryptionOptions`, full Mozilla PSL + ICU IDNA, unified `Base64Codec`, minimal DER, 9->3 Cipher / 6->3 Send models, `~Copyable UserKey`, zero-I/O `VaultPrimitives`. | ~-2,800 |
| **Phase 2** | `feat/v6-phase2-sqlite-outbox` | `VaultStorage` (`libsqlite3`, 7 tables, `DELETE` journal + explicit background close, atomic `outbox_mutations`), remove `VaultFileStore`. | ~-1,600 |
| **Phase 3** | `refactor/v6-phase3-core-sync-network` | `AccountCoordinator` + `UnlockedVault` (remove `VaultSession` & 4 generation counters), chunked `HTTPTransport`, ~90-LOC `AuthMiddleware`, SignalR WebSocket + `NWPathMonitor`, Homelab CA/mTLS/LAN, conflict-copy recovery. | ~-2,200 |
| **Phase 4** | `refactor/v6-phase4-hybrid-autofill` | Local SQLite `display_index` + O(1) cipher read, direct write upload + Outbox fallback, remove `OVS2`/`.ovbox`/`AutoFillAccessState`, single biometric flow, unified FIDO2/fill coordinators. | ~-3,000 |
| **Phase 5** | `feat/v6-phase5-standalone-ssh-agent` | `OpenVaultSSHAgent.app` + `SMAppService.agent`, memory pubkey cache, JIT single-key signing, non-blocking socket teardown, RSA + `session-bind`, 30s deadline, clamshell fallback. | ~-100 |
| **Phase 6** | `refactor/v6-phase6-os26-ui-intents` | Store-first `VaultStore` (drop redundant ViewModels/coordinators), true OS 26 Liquid Glass + semantic tokens, `DataScanner` / `PhotosPicker` / `ShareLink`, `AppIntents` / Spotlight / `ControlWidget`, refresh security gate & docs. | ~-2,800 |
