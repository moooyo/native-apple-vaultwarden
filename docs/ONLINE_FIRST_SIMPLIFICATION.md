# OpenVault Personal Online-First Simplification Plan

**Date:** 2026-12-15
**Status:** Completed (Phases 1–6 merged to `main`)

OpenVault is a personal self-hosted Vaultwarden client for macOS, iOS, and iPadOS. Following the completed Option C simplification ([V5_SIMPLIFICATION.md](V5_SIMPLIFICATION.md)), this plan removes remaining enterprise/distributed-systems reliability machinery and low-value edge modules while preserving every core personal-vault feature and security boundary.

---

## 1. Scope & Boundaries

### Preserved Capabilities & Security Guarantees

- **Multi-account support:** Switching accounts, multi-account `LockFreeAutoFillLease`, and cross-account `ASCredentialIdentityStore` coordination without overwriting sibling accounts.
- **Organizations & collections:** Organization key unwrapping, collection assignment, and permission enforcement.
- **Full AutoFill & Passkey stack:** Zero-network, zero-SQLCipher `OpenVaultAutoFill.appex`, `AutoFillEventInbox` ECIES handoff, and background conditional passkey upgrades (`AutoFillWriteOnlyBox` + `ConditionalPasskeyUpgradeTicket`).
- **In-app account security management:** Master password / KDF changes, 2FA setup/disable/recovery codes, and Login with Device approval.
- **Bitwarden Sends:** Online-only text and file Sends.
- **All transfer formats:** Bitwarden JSON, encrypted JSON, CSV, 1Password 1PUX, and Credential Exchange JSON (CXF), simplified to single-pass online import/export.
- **macOS SSH Agent:** Sandbox-native Unix socket agent and interactive approval panel.
- **Cryptographic & sandbox invariants:** `CArgon2`, `SecretBox` zeroization, process-private vs shared Keychain separation, zero `temporary-exception.*` entitlements (`Scripts/verify-security-boundaries.sh`), Homelab networking (custom endpoints, custom Root CA, SPKI pins, mTLS, custom headers), and read-only protection for unknown remote fields.

### Removed Modules & Mechanisms

- Offline Cipher outbox, permanent local ID bindings (`entity_binding`), 8-round uncertain-create verification (`command_attempt`), conflict parking workspace (`SyncStatusScreen` / `SyncStatusViewModel` / `SyncStatusReport`), and offline chunked upload recovery (`FileUploadRecovery` / `file_upload` / `upload_chunk`).
- SignalR real-time WebSocket/MessagePack push stack (`SignalRClient`, `SignalRMessagePack`, `RealtimePushCoordinator`, `PushNotificationCoalescer`); replaced by foreground sync and manual refresh.
- Server relocation (`ServerRelocation*`) and retained sign-out / fenced removal machinery (`AccountRemoval*`); sign-out clears the account's local cache and Keychain material directly.
- Resumable import checkpoints and receipt tables (`TransferImportSession` checkpoints, `import_row_receipt`, `import_folder_receipt`, `ImportReview`).
- Database-persisted write-lease fencing (`SyncWritePermit`, persistent `AccountSessionLease` checks); replaced with in-memory `lockEpoch` checks and Swift `Task` cancellation.
- Paged binary `.ovsnap v3` snapshot format, `recents.ovrec`, `BlindIndexStore` (`cipher_blind_index`), and persistent projection revision cursors (`ProjectionCoordinator`, `ProjectionCursorStore`, `vault_revision`, `projection_cursor`).
- Password audit module (`Sources/VaultCore/Audit/`, HIBP breach checker, `AuditScreen`, `AuditViewModel`) and website icon fetching (`WebsiteIconFetcher`, `WebsiteIconCache`).
- Redundant in-process protocol/DTO wrappers (`VaultCoreAPI` stub extensions and mirrored DTOs), hand-rolled `LinearRegex`, Bitwarden Type 7 `COSEEncrypt0`, and heavy custom motion wrappers.

---

## 2. Target Online-First Architecture

- **Online-first writes:** All host mutations (Ciphers, Folders, Sends, Attachments) call `BitwardenAPIClient` directly. Upon server confirmation, the returned canonical ID and `revisionDate` update the local SQLCipher cache and `InMemoryVaultIndex`. Offline mutations fail cleanly without mutating the cache or losing open form state.
- **Optimistic concurrency:** Updates check `revisionDate`; if the server copy advanced, the host refreshes the item and prompts the user to overwrite or discard rather than parking offline conflicts.
- **Extension save handoff without an outbox:** `OpenVaultAutoFill.appex` remains network-free and seals new passwords, passkeys, and conditional upgrades into `AutoFillEventInbox`. When the host drains the inbox online, it submits directly to Vaultwarden, updates the local cache, and acknowledges the sealed file. If offline, the file remains in the inbox until the next online sync.
- **SQLCipher as a rebuildable cache:** Local vault tables are pure encrypted cache backed by the server as the single source of truth, eliminating multi-version historical migrations.

---

## 3. Execution Phases

### Phase 1 — Remove Independent Low-Coupling Modules

1. Remove SignalR real-time push (`SignalRClient`, `SignalRMessagePack`, `RealtimePushCoordinator`, `PushNotificationCoalescer`, `notificationsURL` configuration).
2. Remove password audit (`Sources/VaultCore/Audit/`, `VaultCore+Audit`, `AuditScreen`, `AuditViewModel`, `VaultAuditTests`, `VaultHealthModels`, breach-check actions on item detail).
3. Remove website icon fetching (`WebsiteIconFetcher`, `WebsiteIconCache`, `showWebsiteIcons`, `iconsURL` configuration, icon download wiring).

### Phase 2 — Online-First Writes & Outbox Removal

1. Convert Cipher mutations, Attachments, File Sends, and `AutoFillEventInbox` draining to direct online API calls + local cache updates.
2. Delete `OutboxStore`, `SyncEngine+Outbox`, `CommandAttemptStore`, `EntityBindingStore`, `LocalDelivery`, `DeliveryCapacity`, `DeliveryEvidence`, `FileUploadRecovery`, and `FileUploadStore`.
3. Replace `SyncStatusScreen` / `SyncStatusViewModel` / `SyncStatusPresentation` / `SyncStatusReport` with a lightweight sync status indicator (last sync time, error banner, Sync Now, and pending AutoFill inbox count).

### Phase 3 — Remove Relocation, Import Checkpoints & Lease Fencing

1. Delete `ServerRelocation*` and `AccountRemoval*`; make sign-out immediately wipe local account cache and credentials.
2. Simplify bulk import to single-pass parse → preview → online commit while preserving all supported formats (Bitwarden JSON/Encrypted JSON/CSV, 1PUX, CXF).
3. Remove `SyncWritePermit`, DB-persisted session leases, unused `VaultContainer.projectionCoordinator`, and simplify `AccountSessionActor` to in-memory `lockEpoch` + task cancellation.

### Phase 4 — Single-File AutoFill Snapshot, Debounced Refresh & Flat Schema

1. Replace `.ovsnap v3` 64 KiB paged binary format and `recents.ovrec` with an atomic single-file `AES-256-GCM` encrypted snapshot; remove `BlindIndexStore` and `cipher_blind_index`.
2. Replace `ProjectionCoordinator` and `ProjectionCursorStore` with per-account debounced full refresh (snapshot publish + multi-account `ASCredentialIdentityStore` + macOS SSH identities).
3. Flatten `SchemaMigrations.swift` from v1–v11 into a single clean baseline schema containing only active tables.

### Phase 5 — Protocol Slimming, Utility Cleanup & Documentation Convergence

1. Slim `VaultCoreAPI` and `CipherBoundaryModels` while strictly preserving redacted `CipherSummary` list views and JIT secret decryption.
2. Replace `LinearRegex` with Swift `Regex`, remove `COSEEncrypt0` (Type 7 read-only fallback), and reduce `MotionComponents` / `VaultMotion` to lightweight native SwiftUI transitions.
3. Rewrite `docs/ARCHITECTURE.md` and `README.md` to match the simplified implementation and archive superseded V4/V5 proposals under `docs/archive/`.

### Phase 6 — Post-Review Dead-Code Cleanup & Structural Slimming

1. Remove dead blind-index token generation (`BlindIndexKey`, `BlindIndexScope`, `VaultKeyring.blindTokens` / `computeCipherBlindIndexes`), unused `upgradeLegacyCipherKeys`, and legacy Type 0 / Type 1 / 32-byte `UserKey` / `CipherEnvelope` compatibility branches.
2. Clean SignalR/Outbox leftovers in `SyncEngine` (`syncSingleCipher`, `managedProjections`, `publishIncrementalDiff`, `seedPublishedIdentitiesIfAbsent`, and per-cipher ABA generation maps) and delete `SendStore` + `send` / `send_cache_state` tables (17 active SQLCipher tables; Sends are online-only).
3. Replace the global `TransferExportStagingRegistry` singleton and crash-sweep hooks with direct `0600` private temporary file staging (`TransferExportStaging`), slim `NonCooperativeWorkerPool` (FIFO bounded GCD executor without unused priority/budget enums), and split `VaultKeyring` (3 files) and `CipherBoundaryModels` (`CipherDetailModels` + `CipherEditModels`).

---

## 4. Per-Phase Verification Gate

Every phase must pass before merging to `main`:

- `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --disable-automatic-resolution`
- `./Scripts/verify-security-boundaries.sh`
- Unsigned macOS and iOS Simulator builds (including `OpenVaultAutoFill.appex`)
- Live Vaultwarden integration check (`./Scripts/test-integration.sh`) after Phase 2 and Phase 4
