# OpenVault Architecture

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for macOS 26.0, iOS 26.0, and iPadOS 26.0 with **zero third-party SwiftPM dependencies**. It follows an **online-first** host architecture paired with a **zero-network, zero-SQLite AutoFill extension**.

---

## 1. Module Topology

OpenVault is organized into six SwiftPM libraries (plus vendored `CArgon2` and tiny `CDarwinIO` C shims) and four XcodeGen targets (`project.yml`).

```mermaid
flowchart LR
    CArgon2["CArgon2 (C)"] --> VaultPrimitives
    CDarwinIO["CDarwinIO (C)"] --> VaultAutoFillEngine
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
| `CDarwinIO` | Non-variadic C wrapper for Darwin `open_dprotected_np` (Class A file creation). | None |
| `VaultPrimitives` | Cryptography (`SecretBox`, `ErasableBuffer`, `SymmetricCrypto`, `RSACrypto`, shared `ASN1DER` & `StrictBase64`, `KDF`, `KeyStretch`, `TOTP`, `BlindIndex` domain normalization, `PublicSuffixList`), Bitwarden wire protocol models (`CipherPayload`, `EncString`, `CipherResponse`, `SyncResponse`, `SendResponse`), FIDO2/WebAuthn (`CBOR` with native `Float16`, `Fido2Authenticator`, `CredentialKey`), and password/passphrase/username generators. | `CArgon2` |
| `VaultCoreAPI` | Domain capability protocols (`VaultSessionServicing`, `VaultItemServicing`, `VaultSyncServicing`, `VaultSendServicing`, `VaultToolsServicing`, `VaultSSHAgentServicing`) and redacted host/UI boundary models (`CipherSummary`, `CipherDetailView`, `CipherEditDraft`, `CipherPatch`, `SendSummary`, `SendDetailView`, `SendEditDraft`, `SyncOutcome`, `SyncStatusReport`). Never exposes `PlaintextCipher` or `PlaintextSend`. | `VaultPrimitives` |
| `VaultAutoFillEngine` | Least-privilege AutoFill engine: `VaultKeyring` (JIT `decryptDetail` only), `VaultReader` (with single-flight `ensureUnlocked` and `CredentialUpdateTargetResolver`), 2-part encrypted `.ovsnap` v6 `AutoFillSnapshotStore`, `LockFreeAutoFillLease`, lock-free `AutoFillEventInbox`, single-keypair `AutoFillWriteOnlyBox`, `ConditionalPasskeyUpgradeTicketStore`, and `KeychainBridge`. **Never imports `VaultCore` or `SQLite3`, and never hosts `SessionTokenStore` or host encryption/indexing/Send/Attachment crypto.** | `VaultPrimitives`, `CDarwinIO` |
| `VaultCore` | Host runtime: `HostContainerBootstrap`, `SessionTokenStore`, `VaultKeyring+HostCiphers`, `VaultKeyring+SendsAndAttachments`, `VaultHub` (`VaultContainer`) + per-account `AccountRuntime` (single actor per account owning the transition queue, `DerivedProjectionRefresher`, and incremental `InMemoryVaultIndexStore`), dedicated domain services (`SSHAgentController`, lease-fenced `SendService`), `SyncEngine`, `MultiAccountIdentityCoordinator`, `BitwardenAPIClient` + streaming `HTTPTransport`, and single-connection system `SQLite3` `VaultDatabase`. | `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine` |
| `VaultDesignSystem` | Zero-dependency pure SwiftUI design tokens (`VaultTokens`, `VaultMotion`, `GlassResolution`, `MotionComponents`, `Components`, `OTPRingMath`, `PasswordStrengthStyle`) shared by both host apps and `OpenVaultAutoFill.appex`. | None |
| `VaultUI` | Host-only shared SwiftUI views, shared `WebAuthnTwoFactorAssertionSession`, `SessionTimeoutCoordinator`, `WorkspaceCommandCoordinator`, `VaultEventDispatcher`, and focused `@MainActor @Observable` ViewModels (`SyncStatusViewModel`, `VaultListViewModel`, `VaultOverviewStore`, `SettingsViewModel`, `LoginViewModel`, `HomelabNetworkViewModel`, etc.) consuming `VaultCoreAPI` and re-exporting `VaultDesignSystem`. Never linked into `OpenVaultAutoFill.appex`. | `VaultDesignSystem`, `VaultPrimitives`, `VaultCoreAPI` |

---

## 2. Online-First Data Flow & Sync

Vaultwarden is the single source of truth for all vault entities.

- **Direct online mutations:** Creating, editing, trashing, restoring, archiving, permanently deleting, or moving ciphers; creating/renaming/deleting folders; uploading/downloading/deleting attachments; and creating/updating/deleting text or file Sends call `BitwardenAPIClient` directly. On server confirmation, `VaultContainer` updates the local SQLite cache, patches `InMemoryVaultIndex`, and triggers a per-account derived projection refresh. Offline host writes fail closed without mutating cached rows.
- **Optimistic concurrency & stale-pull guard:** Updates submit `lastKnownRevision`. Full sync pulls capture `searchRequiredRevision` prior to `GET /api/sync`; if a local online write commits while a pull is in flight, `SyncEngine` discards the stale response and re-pulls (up to 2 retries) rather than overwriting newer local state.
- **Foreground & manual sync:** `SyncEngine.syncIfNeeded` checks `GET /api/accounts/revision-date` before issuing a full `GET /api/sync`. Full pulls validate response completeness (`InventoryCoverage`) and commit account, organizations, collections, folders, ciphers, attachments, equivalent domains, and sync watermark inside one atomic `BEGIN IMMEDIATE` transaction (`SyncCommitStore`). Sends are online-only without a local SQLite cache.
- **Strict modern cryptography & unknown remote field protection:** Vaultwarden Type 2 (`AES-256-CBC + HMAC-SHA256`) symmetric envelopes and RSA-OAEP Type 3/4 keys are enforced end to end. Unknown or unsupported Bitwarden encryption types parse on the wire without crashing sync and fail closed as read-only rather than overwriting remote data.

---

## 3. Single-Connection System SQLite Cache (`VaultDatabase`)

Local storage (`Sources/VaultCore/Storage/`) is a rebuildable single-connection system `SQLite3` cache stored in the app-private Application Support directory under `FileProtectionType.complete` (iOS) / FileVault (macOS), `0o600`, `isExcludedFromBackup = true`, and `PRAGMA secure_delete = ON`. Vault payloads (`cipher`, `folder`, `organization`, `collection`, `attachment`) remain end-to-end encrypted with Bitwarden Type 2 envelopes (`EncString`). `VaultDatabase` runs on a dedicated non-cooperative `DispatchSerialQueue` custom actor executor (`SQLITE_OPEN_NOMUTEX`) with liveness-guarded statement caching (`StatementCacheLiveness`) and automatic rebuild if an unreadable legacy file (`SQLITE_NOTADB`) is encountered on startup.

`SchemaMigrations.currentVersion` is `1`, defining 17 active tables in a single baseline DDL:

- **Account & isolation:** `account`, `account_session`, `server_profile`, `account_binding`.
- **Vault entities:** `cipher`, `folder`, `organization`, `collection`, `attachment`, `sync_state`.
- **Host auxiliary state:** `passkey_import_receipt`, `recent_use`, `generator_history`, `ssh_agent_public_identity`, `app_preference`, `published_credential_identities`, `account_equivalent_domains`.

No OAuth refresh tokens, biometric envelopes, or plaintext FTS5 search tables exist in `VaultDatabase`.

---

## 4. Per-Account Concurrency, Search & Derived Refresh

- **Per-account `AccountRuntime` & `AccountSessionRegistry`:** `VaultHub` (`VaultContainer`) routes per-account operations to a single isolated `AccountRuntime` actor per account, directly owning the priority-preempting `.signOut > .lock > .normal` transition queue, monotonic `sessionEpoch`, `AccountSyncSupervisor`, cancellable `DerivedProjectionRefresher`, `BitwardenAPIClient` (sharing bounded `NonCooperativeWorkerPool.shared`), `SyncEngine`, and reference-backed `InMemoryVaultIndexStore`.
- **Atomic in-memory lease fencing:** Active sessions mint `AccountSessionLease` inside `AccountRuntime` transitions and revoke it first on lock/sign-out, immediately cancelling in-flight syncs and `HTTPTransport` sessions, wiping `VaultKeyring` key material, and dropping `InMemoryVaultIndexStore`.
- **Unified reactive UI event delivery (`VaultEventDispatcher`):** Both macOS (`MacAppState`) and iOS (`IOSUnlockedWorkspace`, `IOSFolderDetailView`, `IOSHiddenItemsView`, `IOSSearchTab`) subscribe to the single shared `VaultEventDispatcher` (via `subscribe` and coalescing `vaultInvalidations(accountID:)` streams), eliminating per-view revision tokens and redundant post-mutation reloads. Generation-deduplicated auto-sync and AutoFill inbox prompt/drain helpers live directly on `SyncStatusViewModel`.
- **Immediate sign-out wipe:** `AuthCoordinator.performSignOut` deletes the account's Keychain tokens, biometric unlock envelope, custom HTTP headers, AutoFill lease, conditional passkey upgrade tickets, `AutoFillWriteOnlyBox` keypair, `snapshot.ovsnap`, `AutoFillEventInbox` files, OS credential identities, SSH approval cache, per-account preferences, and the SQLite `account` row (cascading all cached vault rows).
- **Batched zero-secret search (`InMemoryVaultIndexStore`):** Built from a single consistent `database.readSnapshot` turn and batched `VaultKeyring.decryptSearchDocuments` / `decryptFolderNames` / `decryptCollectionNames` (3 actor hops total on unlock) over display metadata only (never passwords, TOTP seeds, private keys, hidden fields, or reprompt-protected notes), then patched incrementally on mutations.
- **Target-selective coalesced derived refresh (`DerivedProjectionRefresher`):** Single-flight per-account refresher with cancellable waiters routing updates by mutated `CipherType` across:
  1. 2-part encrypted `snapshot.ovsnap` v6 publication (`AutoFillSnapshotStore`).
  2. Multi-account `ASCredentialIdentityStore` publication via zero-secret `VaultKeyring.decryptIdentityProjections` and `MultiAccountIdentityCoordinator`.
  3. macOS SSH public identity refresh (`ssh_agent_public_identity` + in-process `SSHAgentServer`).

---

## 5. Zero-SQLite AutoFill & Passkey Extension

`OpenVaultAutoFill.appex` runs inside a strict memory budget with zero network entitlements and zero SQLite dependency.

- **2-Part encrypted snapshot (`snapshot.ovsnap`, format v6):** Published atomically via `DurableAtomicFileIO` (`open_dprotected_np` with `PROTECTION_CLASS_COMPLETE` on iOS, `0o600`, `isExcludedFromBackup = true`, `fsync(fd)` + `rename` + `fsync(dirFD)`) under `<AppGroup>/snapshots/<accountTag>/snapshot.ovsnap`:
  - **68-byte authenticated prefix:** `magic ("OVSN")`, version `6`, monotonic `generation`, `accountTag`, 32-byte per-publish CSPRNG salt, and `indexCiphertextLen`, with per-file HKDF-SHA256 `fileEncKey` and `nonceBase12` plus Keychain anti-rollback watermark (`SnapshotGenerationWatermarkStore`).
  - **Part 1 (Sealed Index):** Single AES-256-GCM sealed JSON payload (AAD binding `prefix68 || totalFileBytes`) holding metadata, zero-secret display records with real `(blobOffset, blobLength)` locators, normalized lookup maps (`cipherID`, `baseDomain`, `host`, `rpID`, `credentialID`), special URI rules, and recent login indices. Decrypted once on open and wiped on close.
  - **Part 2 (Per-Cipher Blobs):** Individually AES-256-GCM sealed `AutoFillSnapshotCipher` blobs read strictly on demand via single `Darwin.pread` + JIT decryption for the chosen credential (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, `activeReads` refcount). Strictly excludes SSH keys and trashed/archived items.
- **Race-free extension-to-host handoff (`AutoFillEventInbox`):** Newly saved passwords, registered passkeys, WebAuthn `signCount` updates, relying-party credential update reports (protected by `performExpiringActivity` on iOS), and background conditional passkey upgrades (single active host-provisioned `AutoFillWriteOnlyBox` P-256 ECIES keypair + single-item expiring `ConditionalPasskeyUpgradeTicket`) are written via `renamex_np(RENAME_EXCL)` + `fsync(dirFD)` under a flat 256-file cap. Scanning and draining unwrap the write-only private key once per pass.

---

## 6. Networking & macOS SSH Agent

- **Custom endpoints, streaming byte caps & reverse-proxy headers:** Supports single-origin Vaultwarden `baseURL`, optional split `identityURL` / `apiURL` overrides, loopback HTTP ports for local integration tests, and per-account custom HTTP headers (such as Cloudflare Access service tokens) stored in a single host-private Keychain item and strictly scoped to the configured server origin. Ephemeral `URLSession` enforces zero cookies, zero HTTP caching, strict redirect blocking, and streaming response byte-cap enforcement via `URLSession.bytes(for:delegate:)`.
- **macOS SSH Agent:** `SSHAgentServer` runs inside the sandboxed macOS host over an App Group Unix domain socket, serving public identities from `ssh_agent_public_identity` and gating Ed25519/ECDSA/RSA-SHA2 private-key signing behind `MacSSHApprovalPanel` + Touch ID + JIT decryption.
- **Account security & bulk migration:** Two-factor sign-in (TOTP, Email, WebAuthn/FIDO2, YubiKey, Duo) is supported natively in-app. Master password/KDF changes, 2FA configuration/recovery codes, and bulk vault imports/exports are managed directly via Vaultwarden's Web Vault so OpenVault stays focused on daily vault access, AutoFill/Passkeys, Sends, Attachments, and macOS SSH signing.

---

## 7. Security Boundaries & Verification

Static and bundle-level invariants enforced by `./Scripts/verify-security-boundaries.sh`:

- Zero `com.apple.security.temporary-exception.*` or `disable-library-validation` entitlements on any app or extension target.
- Zero `SQLCipher` or `swift-syntax` dependencies in `Package.swift`.
- `OpenVaultAutoFill.appex` carries zero network entitlements and never links `VaultCore`, `VaultUI`, `VaultCoreAPI`, or `SQLite3`.
- Process-private Keychain access group for OAuth tokens and custom HTTP header values; separate shared App Group Keychain for biometric unlock envelopes, `LockFreeAutoFillLease`, and snapshot watermarks.
- Thin UI shell invariant: non-composition-root files under `App/` never import `VaultCore` directly.
- `VaultDatabase` baseline schema never defines `refresh_token`, `remembered_device`, `biometric_envelope`, or plaintext search tables.
