# OpenVault Architecture

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for macOS 26.0, iOS 26.0, and iPadOS 26.0. It follows an **online-first** host architecture paired with a **zero-network, zero-SQLCipher AutoFill extension**.

---

## 1. Module Topology

OpenVault is organized into six SwiftPM libraries (plus one vendored C library) and four XcodeGen targets (`Config/project.yml`).

```mermaid
flowchart LR
    CArgon2["CArgon2 (C)"] --> VaultPrimitives
    VaultPrimitives --> VaultCoreAPI
    VaultPrimitives --> VaultAutoFillEngine
    VaultCoreAPI --> VaultCore
    VaultAutoFillEngine --> VaultCore
    VaultDesignSystem["VaultDesignSystem (Zero-Dep)"] --> VaultUI
    VaultCoreAPI --> VaultUI
    VaultPrimitives --> VaultUI

    VaultCore --> HostApps["OpenVault (macOS / iOS)"]
    VaultUI --> HostApps
    VaultDesignSystem --> HostApps
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultDesignSystem --> AutoFillAppex
```

| Target | Responsibility | Key Dependencies |
| --- | --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` (`20190702`) for Argon2id KDF. | None |
| `VaultPrimitives` | Cryptography (`SecretBox`, `SymmetricCrypto`, `RSACrypto`, `KDF`, `KeyStretch`, `TOTP`, `BlindIndex` domain normalization, `PublicSuffixList`), Bitwarden wire protocol models (`CipherPayload`, `EncString`, `CipherResponse`, `SyncResponse`, `SendResponse`), FIDO2/WebAuthn (`CBOR`, `Fido2Authenticator`, `CredentialKey`), and password/passphrase/username generators. | `CArgon2` |
| `VaultCoreAPI` | Domain capability protocols (`VaultSessionServicing`, `VaultItemServicing`, `VaultSyncServicing`, `VaultSendServicing`, `VaultTransferServicing`, `VaultToolsServicing`, `VaultSSHAgentServicing`) and redacted host/UI boundary models (`CipherSummary`, `CipherDetailView`, `CipherEditDraft`, `CipherPatch`, `SendSummary`, `SendDetailView`, `SendEditDraft`, `SyncOutcome`, `SyncStatusReport`, `TransferImportFormat`, `TransferExportFormat`, `TransferImportPreview`, `TransferExportFile`). Never exposes `PlaintextCipher` or `PlaintextSend`. | `VaultPrimitives` |
| `VaultAutoFillEngine` | Least-privilege AutoFill engine: `VaultKeyring`, `VaultReader` (with single-flight `ensureUnlocked(reason:targetAccountID:)` and `CredentialUpdateTargetResolver`), paged `.ovsnap` v5 `AutoFillSnapshotStore`, `LockFreeAutoFillLease`, lock-free `AutoFillEventInbox`, `AutoFillWriteOnlyBox`, `ConditionalPasskeyUpgradeTicketStore`, and `KeychainBridge`. **Never imports `VaultCore` or `SQLCipher`, and never hosts `DatabaseKeyProvider`, `SessionTokenStore`, or Send/Attachment crypto.** | `VaultPrimitives` |
| `VaultCore` | Host runtime: `HostContainerBootstrap`, `DatabaseKeyProvider`, `SessionTokenStore`, `VaultKeyring+SendsAndAttachments`, lock-free `VaultHub` (`VaultContainer`) + per-account `AccountRuntime` (`AccountEngine`, `AccountSessionActor`, `AccountMutationLedger`, `DerivedProjectionRefresher`, incremental `InMemoryVaultIndexStore`), dedicated domain services (`SSHAgentController`, `TwoFactorService`, `DeviceApprovalService`, lease-fenced `SendService`, streaming `TransferService`), `SyncEngine`, single-owner `MultiAccountIdentityCoordinator`, `BitwardenAPIClient` + Homelab `HTTPTransport`, and SQLCipher `VaultDatabase` with `SQLiteReadPool`. | `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `SQLCipher` |
| `VaultDesignSystem` | Zero-dependency pure SwiftUI design tokens (`VaultTokens`, `VaultMotion`, `GlassResolution`, `MotionComponents`, `Components`, `OTPRingMath`, `PasswordStrengthStyle`) shared cleanly by both host apps and `OpenVaultAutoFill.appex`. | None |
| `VaultUI` | Host-only shared SwiftUI views, `HostSessionCoordinator`, `SessionTimeoutCoordinator`, `WorkspaceCommandCoordinator`, `VaultEventDispatcher`, and focused `@MainActor @Observable` ViewModels consuming `VaultCoreAPI` and re-exporting `VaultDesignSystem`. Never linked into `OpenVaultAutoFill.appex`. | `VaultDesignSystem`, `VaultPrimitives`, `VaultCoreAPI` |

---

## 2. Online-First Data Flow & Sync

Vaultwarden is the single source of truth for all vault entities.

- **Direct online mutations:** Creating, editing, trashing, restoring, archiving, permanently deleting, or moving ciphers; creating/renaming/deleting folders; uploading/downloading/deleting attachments; and creating/updating/deleting text or file Sends call `BitwardenAPIClient` directly. On server confirmation, `VaultContainer` updates the local SQLCipher cache, patches `InMemoryVaultIndex`, and triggers a per-account derived projection refresh. Offline host writes fail closed without mutating cached rows.
- **Optimistic concurrency:** Updates submit `lastKnownRevision`. On server conflict (`revisionDate` mismatch), the host surfaces a conflict error so the user can refresh and re-apply intentionally.
- **Foreground & manual sync:** `SyncEngine.syncIfNeeded` checks `GET /api/accounts/revision-date` before issuing a full `GET /api/sync`. Full pulls validate response completeness (`InventoryCoverage`) and commit account, organizations, collections, folders, ciphers, attachments, equivalent domains, and sync watermark inside one atomic `BEGIN IMMEDIATE` SQLCipher transaction (`SyncCommitStore`). Sends are online-only and queried directly from Vaultwarden without a local SQLite cache.
- **Strict modern cryptography & unknown remote field protection:** Vaultwarden Type 2 (`AES-256-CBC + HMAC-SHA256`) symmetric envelopes and RSA-OAEP Type 3/4 keys are enforced end to end. Unknown or unsupported Bitwarden encryption types (such as Type 7 `COSE_Encrypt0`) parse on the wire without crashing sync and fail closed as read-only / unsupported rather than overwriting remote data.

---

## 3. SQLCipher Encrypted Cache (`VaultDatabase`)

Local storage (`Sources/VaultCore/Storage/`) is a rebuildable SQLCipher cache encrypted with a device-Keychain-wrapped 256-bit key (`DatabaseKeyProvider`) and `PRAGMA secure_delete = ON`. `VaultDatabase` executes all write transactions on a dedicated non-cooperative `DispatchSerialQueue` writer executor (`SQLITE_OPEN_NOMUTEX`) and routes concurrent read queries through a bounded WAL read-only connection pool (`SQLiteReadPool`, 2 readers on iOS and 2–4 on macOS, draining all readers prior to `wal_checkpoint(TRUNCATE)` on background suspension). Both `cipher` and `folder` store an indexed canonical `revision_order_key` (`RevisionTimestamp.orderingKey`) so scope and folder queries satisfy `ORDER BY revision_order_key DESC, id ASC` directly from `idx_cipher_scope` / `idx_folder_order` with zero UDFs or temp B-tree sorts.

`SchemaMigrations.currentVersion` is `1`, defining 17 active tables in a single baseline DDL:

- **Account & isolation:** `account`, `account_session` (enforcing a single active account), `server_profile`, `account_binding` (scoping local account IDs by `(profile_id, remote_id)` with `forget_binding` cleanup trigger).
- **Vault entities:** `cipher`, `folder`, `organization`, `collection`, `attachment`, `sync_state`.
- **Host auxiliary state:** `passkey_import_receipt`, `recent_use`, `generator_history`, `ssh_agent_public_identity` (with invalidation triggers on `cipher` and `organization` updates), `app_preference`, `published_credential_identities` (for multi-account OS QuickType preservation), `account_equivalent_domains`.

No plaintext OAuth refresh tokens, biometric envelopes, or FTS5 search tables exist in `VaultDatabase`.

---

## 4. Per-Account Concurrency, Search & Derived Refresh

- **De-actored `VaultHub`, per-account `AccountRuntime` & `AccountSessionRegistry`:** `VaultHub` (`typealias VaultContainer = VaultHub`) is a lock-free `final class: Sendable` router eliminating global actor serialization across accounts. Each signed-in account owns an isolated `AccountRuntime` (`typealias AccountEngine = AccountRuntime`) registered in `AccountSessionRegistry` (reference-counted eviction + `lockAll()` barrier), hosting its `AccountSessionActor` (priority-preempting `.signOut > .lock > .normal` transition queue + cancellable waiters + monotonic `sessionEpoch` + atomic lock-free lease shadow), consolidated per-account gates (`localCommitGate`, `syncGate`, `importGate`, `handoffDrainGate`, `networkConfigGate`), `AccountMutationLedger` (protecting concurrent local mutations against stale `api.sync()` pulls alongside SQL `revision_order_key` fences), `AccountSyncSupervisor`, `DerivedProjectionRefresher`, `BitwardenAPIClient`, `SyncEngine`, and reference-backed `InMemoryVaultIndexStore`. Dedicated domain services consume `AccountExecutionContext` cleanly with zero global actor contention.
- **Atomic in-memory lease fencing:** Active sessions mint and install `AccountSessionLease` (equatable by `(accountID, sessionID, generation)`) strictly inside `AccountSessionActor` transitions and revoke it first on lock/sign-out. Locking or signing out immediately invalidates the lease, cancels in-flight syncs and `HTTPTransport` sessions, wipes `VaultKeyring` key material, and drops `InMemoryVaultIndexStore`.
- **Immediate sign-out wipe:** `AuthCoordinator.performSignOut` deletes the account's Keychain tokens, biometric unlock envelope, Homelab secrets, AutoFill lease, conditional passkey upgrade tickets, `AutoFillWriteOnlyBox` keypair, `snapshot.ovsnap`, `AutoFillEventInbox` files, OS credential identities, SSH approval cache, staged export files, per-account preferences, and the SQLCipher `account` row (cascading all cached vault rows).
- **Incremental zero-secret search (`InMemoryVaultIndexStore`):** Reference-backed index owned inside `AccountRuntime` (zero CoW duplication), built lazily from decrypted display metadata only (never passwords, TOTP seeds, private keys, hidden fields, or reprompt-protected notes) and patched incrementally in place on mutations (`applyDelta`) with O(1) overview counters, pre-sorted views, and O(log N) binary-search keyset cursors.
- **Target-selective coalesced derived refresh (`DerivedProjectionRefresher`):** Single-flight per-account refresher (debounced in host apps, cancelling in-flight passes on lock/sign-out) routing updates by mutated `CipherType` across three derived outputs:
  1. Single-file paged `snapshot.ovsnap` v5 publication (`AutoFillSnapshotStore`).
  2. Multi-account `ASCredentialIdentityStore` publication via zero-secret `VaultKeyring.decryptIdentityProjections` and atomic SQLite-first `MultiAccountIdentityCoordinator`.
  3. macOS SSH public identity refresh (`ssh_agent_public_identity` + in-process `SSHAgentServer`).
  Failed targets remain marked dirty in memory and retry automatically on the next sync or unlock.

---

## 5. Zero-SQLCipher AutoFill & Passkey Extension

`OpenVaultAutoFill.appex` runs inside a strict memory budget with zero network entitlements and zero SQLCipher dependency.

- **Paged blind-indexed encrypted snapshot (`snapshot.ovsnap`, format v5):** Published atomically (`open_dprotected_np` with `PROTECTION_CLASS_COMPLETE` on iOS, `0o600`, `isExcludedFromBackup = true`, `fsync(fd)` + `rename` + `fsync(dirFD)`) under `<AppGroup>/snapshots/<accountTag>/snapshot.ovsnap`. Uses a 64-byte authenticated header (`magic "OVSN"`, version `5`, monotonic `generation`, `accountTag`, 32-byte per-publish CSPRNG salt), HKDF-SHA256-derived per-file encryption/blind-index/nonce-base keys, a sealed section directory (`0x0000` with fence pointers and exact `totalFileBytes`), sorted 28-byte blind-index pages (`0x0010`–`0x0014` for cipher ID, base domain, host, RP ID, credential ID) plus special URI rules (`0x0015`), 32 KiB zero-secret display-metadata pages (`0x0020`), and 64 KiB encrypted-blob pages (`0x0030`) with per-page 46-byte AAD and per-account Keychain anti-rollback watermark (`SnapshotGenerationWatermarkStore`). Strictly excludes SSH keys and trashed/archived items.
- **O(1) `pread` lookup & JIT secret decryption (`VaultReader`):** Validates per-account `LockFreeAutoFillLease` before and after biometric `UserKey` unwrap, opens `snapshot.ovsnap` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`), and performs offset-based `pread` lookups through a 4-page bounded `ErasableBuffer` LRU cache (evicted on `didReceiveMemoryWarning()`). Passwords, TOTP codes, and FIDO2 private keys remain Bitwarden-encrypted inside `0x0030` until JIT decryption for a single chosen credential. URI regex rules use Swift's native `Regex` guarded against oversized patterns, lookarounds, backreferences, and nested quantifiers.
- **Race-free extension-to-host handoff (`AutoFillEventInbox`):** Newly saved passwords, registered passkeys, monotonic WebAuthn `signCount` updates (with 64 reserved inbox slots and fail-closed staging), relying-party credential update reports, and background conditional passkey upgrades (unidirectional host-provisioned `AutoFillWriteOnlyBox` P-256 ECIES + per-account/domain `ConditionalPasskeyUpgradeTicket` with atomic `SecItemAdd` single-use claim) are written via `renamex_np(RENAME_EXCL)` + `fsync(dirFD)`. The extension inspects events via zero-side-effect `inspectPendingSnapshot`; only the host executes `drainAndCompact` (quarantine, compaction, and stale `.tmp` sweeping), records completion receipts in `passkey_import_receipt`, updates the local cache, and acknowledges drained files.

---

## 6. Transfer, Homelab Networking & macOS SSH Agent

- **Single-pass Transfer (`TransferEngine`):** Supports importing Bitwarden JSON, Bitwarden Encrypted JSON, Bitwarden/Apple/browser CSV, 1Password `.1pux` ZIP archives, and Credential Exchange Format (CXF), and exporting personal items to Bitwarden JSON, Encrypted JSON, and CSV via `0o600` staged temporary files. Import performs an in-memory parse preview (`previewImport`) followed by a single-pass online folder creation + 50-item batched online cipher creation + one aggregated derived projection refresh.
- **Homelab networking:** Per-account custom base/identity/API endpoints, custom Root CA DER certificates, SPKI SHA-256 pins, client PKCS#12 certificates (mTLS), and custom HTTP headers. Public endpoints/CAs/pins live in `app_preference`; header values and client certificate credentials live strictly in the host-private Keychain (`SessionTokenStore`).
- **macOS SSH Agent:** `SSHAgentServer` runs inside the sandboxed macOS host over an App Group Unix domain socket, serving public identities from `ssh_agent_public_identity` and gating private-key signing behind `MacSSHApprovalPanel` + JIT decryption.

---

## 7. Security Boundaries & Verification

Static and bundle-level invariants enforced by `./Scripts/verify-security-boundaries.sh`:

- Zero `com.apple.security.temporary-exception.*` or `disable-library-validation` entitlements on any app or extension target.
- `OpenVaultAutoFill.appex` carries zero network entitlements and never links `VaultCore` or `SQLCipher`.
- Process-private Keychain access group for OAuth tokens and Homelab secrets; separate shared App Group Keychain for biometric unlock envelopes, `LockFreeAutoFillLease`, and snapshot watermarks.
- Thin UI shell invariant: non-composition-root files under `App/` never import `VaultCore` directly.
- `VaultDatabase` baseline schema never defines `refresh_token`, `remembered_device`, `biometric_envelope`, or plaintext search tables.
