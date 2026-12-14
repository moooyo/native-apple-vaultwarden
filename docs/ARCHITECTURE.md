# OpenVault Architecture

OpenVault is a native Swift 6.2 password manager client for self-hosted Vaultwarden and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK, targets personal-vault scale (≤ 5,000 items), and enforces strict Swift 6 concurrency with zero compiler macro plugins and zero `swift-syntax` dependencies.

This document describes the **current implemented architecture**. Historical design proposals and qualification logs live under [Historical Design Records](#historical-design-records).

---

## 1. Module & Trust-Boundary Architecture

OpenVault splits all domain, cryptographic, AutoFill, and UI code into **5 SwiftPM libraries** and **1 vendored C target**:

```text
                         ┌───────────────────────┐
                         │        CArgon2        │  Vendored phc-winner-argon2
                         └───────────┬───────────┘  (20190702, pthreads + NEON)
                                     ▼
                         ┌───────────────────────┐
                         │    VaultPrimitives    │  Pure Crypto, FIDO2, Generators,
                         │ (zero I/O, no SQLite) │  CipherEnvelope (0–7), PSL, Regex,
                         └─────┬───────────┬─────┘  Canonical Wire & Boundary DTOs
                               │           │
              ┌────────────────┘           └────────────────┐
              ▼                                             ▼
┌───────────────────────────┐                 ┌───────────────────────────┐
│       VaultCoreAPI        │                 │    VaultAutoFillEngine    │
│  Redacted Service Contract│                 │  Zero-SQLCipher Keyring,  │
│  Models, SyncStatusReport │                 │  Atomic .ovsnap v3,       │
└─────┬───────────────┬─────┘                 │  Multi-Account Lease,     │
      │               │                       │  ECIES Inbox, VaultReader │
      ▼               │                       └─────────────┬─────────────┘
┌───────────────┐     │                                     │
│    VaultUI    │     └──────────────────┬──────────────────┘
│ DesignSystem, │                        ▼
│ VMs, SharedUI │          ┌───────────────────────────┐
└───────────────┘          │         VaultCore         │  Privileged Domain Engine:
                           │  VaultContainer (Hub),    │  SQLCipher 4.17.0 WAL,
                           │  AccountEngine, SyncEngine│  InMemoryVaultIndex,
                           │  Cipher Outbox, SignalR,  │  Homelab TLS/mTLS/Headers,
                           │  Transfer, Audit, SSHAgent│  CredentialIdentityPublisher
                           └───────────────────────────┘
```

### Library Responsibilities

| Library | Dependencies | Role & Key Components |
| :--- | :--- | :--- |
| **`CArgon2`** | None | Unmodified upstream `phc-winner-argon2` (`20190702`) built with `pthreads` lane parallelism and Apple Silicon NEON vectorization. |
| **`VaultPrimitives`** | `CArgon2` | Pure value-type foundation with zero filesystem, network, or SQLCipher I/O: `SecretBox` (`~Copyable` zeroing buffers), `SymmetricCrypto`, `RSACrypto`, `CipherEnvelope` (Types `0`–`6` + Type `7` `COSE_Encrypt0` XChaCha20-Poly1305 / `COSE_Key`), `PublicSuffixList` (UTS #46 IDNA compiled trie), `EquivalentDomainMatcher`, linear-time Thompson NFA/DFA regex matcher, WebAuthn L3 `Fido2` (ES256/EdDSA/RS256, CTAP2 SHA-256 `prf`), password/passphrase/username/TOTP generators, `RevisionTimestamp`, and wire/boundary models. |
| **`VaultCoreAPI`** | `VaultPrimitives` | Thin redacted boundary between host core and UI: `VaultCoreServicing` protocol family (`VaultAuthServicing`, `VaultCipherServicing`, `VaultFolderServicing`, `VaultSyncServicing`, `VaultToolsServicing`, `VaultSSHServicing`, `TransferExportServicing`), concrete `SyncStatusReport`, `FeatureCapabilities`, `HomelabNetworkConfig`, `CipherSummary` / `CipherDetailView` / `CipherPatch`, and `VaultCoreError`. Never exposes `PlaintextCipher` or raw key bytes. |
| **`VaultAutoFillEngine`** | `VaultPrimitives` | Least-privilege security substrate linked by both the host app and AutoFill extensions with **zero SQLCipher** and **zero network**: `VaultKeyring`, Data Protection `KeychainBridge`, `SessionTokenStoring`, multi-account `LockFreeAutoFillLease`, 4-slot `ConditionalPasskeyUpgradeTicketStore`, atomic `.ovsnap v3` `AutoFillSnapshotStore` + `recents.ovrec`, P-256 ECIES `AutoFillEventInbox`, and streaming `VaultReader`. |
| **`VaultCore`** | `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `SQLCipher` | Privileged in-process domain engine: `VaultContainer` + per-account `AccountEngine` actors, `AccountSessionActor` FSM, single-writer SQLCipher `VaultDatabase`, unlocked allowlist `InMemoryVaultIndex`, `BitwardenAPIClient` + `AuthMiddleware` + per-account Homelab TLS/mTLS/CA/SPKI/headers, `SignalRClient` + `RealtimePushCoordinator`, `SyncEngine` (incremental pull, Cipher-only outbox, fail-closed conflict parking), `FileUploadRecovery`, `ProjectionCoordinator`, `Transfer` (import/export), `VaultAudit`, and macOS `SSHAgentServer`. |
| **`VaultUI`** | `VaultPrimitives`, `VaultCoreAPI` | Zero-privilege presentation layer: `VaultTokens` design system, `@MainActor @Observable` ViewModels, cross-platform SwiftUI screens (`LoginScreen`, `UnlockScreen`, `ItemDetailScreen`, `ItemEditSheet`, `SyncStatusScreen`, `SendWorkspaceScreen`, `TransferScreen`, `AuditScreen`, `CodesScreen`, `GeneratorScreen`, `SettingsScreen`, `HomelabNetworkSheet`), and `Localizable.xcstrings` (`en` & `zh-Hans`). |

### Platform Targets (`Config/project.yml`)

| Target | Product | Linked Libraries | Security Boundary |
| :--- | :--- | :--- | :--- |
| **`OpenVault`** (macOS) | `OpenVault.app` | `VaultUI`, `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | App Sandbox, Hardened Runtime, network client, user-selected files + bookmarks, App Group, process-private + shared Data Protection Keychain. **Zero** `temporary-exception.*` entitlements. Runs `VaultContainer` and sandbox-native `SSHAgentServer` in-process; embeds `OpenVaultAutoFill.appex`. |
| **`OpenVault-iOS`** (iOS / iPadOS) | `OpenVault.app` | `VaultUI`, `VaultCore`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultPrimitives` | In-process `VaultContainer` with background SQLCipher suspension, backup-excluded private DB, `BGProcessingTask` AutoFill inbox drain, App Group, process-private + shared Data Protection Keychain; embeds `OpenVaultAutoFill.appex`. |
| **`OpenVaultAutoFill-macOS` / `-iOS`** | `OpenVaultAutoFill.appex` | `VaultAutoFillEngine`, `VaultUI`, `VaultPrimitives` | App Group + shared Data Protection Keychain only. **Zero** network entitlements, **zero** `VaultCore`, **zero** `SQLCipher`, and **zero** access to the host's process-private Keychain group. |

---

## 2. Key Management & Secret Isolation

- **Master key & user key lifecycle.** Master keys are derived off the Swift cooperative executor via PBKDF2-HMAC-SHA256 or Argon2id (`CArgon2`). Unwrapped per-account symmetric user keys, RSA private keys, and organization keys live only inside `VaultKeyring` in erasable memory buffers (`ErasableBuffer` / `SecretBox`) and are zeroized immediately on lock, sign-out, account removal, or session lease invalidation.
- **Keychain separation.** Host-only secrets (refresh/access tokens, database passphrase, Homelab custom header secrets, mTLS client credentials) are stored in the host's **process-private** Data Protection Keychain access group. Only AutoFill-required artifacts (snapshot generation watermarks, `LockFreeAutoFillLease`, `ConditionalPasskeyUpgradeTicketStore`, and AutoFill inbox keys) reside in the shared Keychain group.
- **Redacted UI boundary.** List browsing operates strictly on non-secret `CipherSummary` values. Sensitive fields (passwords, TOTP secrets, CVVs, SSNs, SSH private keys, hidden custom fields, reprompt-protected notes) are decrypted just-in-time on explicit detail/reveal actions through `VaultCoreAPI`.

---

## 3. Runtime Concurrency & Account Isolation

- **`VaultContainer` & per-account `AccountEngine`.** `VaultContainer` owns shared infrastructure (`VaultDatabase`, `VaultKeyring`, `AutoFillSnapshotStore`, `NonCooperativeWorkerPool`, `KeychainBridge`) and routes every account operation through an isolated per-account `AccountEngine` holding its own `AccountSessionActor`, `SyncEngine`, `BitwardenAPIClient`, `ProjectionCoordinator`, `InMemoryVaultIndex`, and `AccountSyncSupervisor`.
- **Session lease fencing.** Unlocking or signing into an account mints a monotonic `AccountSessionLease` (`accountID`, `sessionEpoch`, `writerToken`) recorded in `VaultDatabase`. Every host write, sync commit, outbox claim, and projection cursor advance checks `database.accepts(lease)` / `SyncWritePermit`, preventing stale in-flight tasks from writing after lock, sign-out, background resume, or server relocation.
- **Background worker pool.** Synchronous CPU- and I/O-heavy operations (Argon2id/PBKDF2, file chunk encryption/decryption, bulk transfer parsing) execute on `NonCooperativeWorkerPool` — a lightweight ~150-line lock-bounded concurrent GCD queue supporting priority ordering (`lifecycle > interactive > delivery > maintenance`), immediate queued cancellation, and chunked `ExecutionContext` cancellation without blocking Swift's cooperative executor.
- **iOS background suspension.** On iOS background transition, the host closes SQLCipher cleanly (`suspendAndClose`) and locks or renews leases on resume (`reopen`). Reopen never creates a missing database file, and iOS resume strictly uses `loadExisting()` for the database passphrase rather than generating a new key.

---

## 4. Storage Model (Host Schema 11)

OpenVault uses a **single encrypted SQLCipher 4.17.0 WAL database** (`VaultDatabase` actor, schema version `11`) with one writer serialized inside the actor and no secondary search database on disk.

- **Open-time schema guard.** Before enabling WAL or running migrations, `VaultDatabase.openHandle` inspects `PRAGMA user_version` on both `.readWrite` and `.readOnly` opens: future schema versions (`> 11`) fail closed immediately, `.readOnly` requires exact schema `11`, and `reopen` disables `SQLITE_OPEN_CREATE`.
- **Identity & binding model.**
  - **Ciphers** retain permanent local working IDs from offline creation. When the server confirms a `POST`, `entity_binding` records an immutable `(account_id, local_id, server_id, 'cipher')` edge in the same transaction so local references in `cipher`, `outbox`, `attachment`, `cipher_blind_index`, `recent_use`, `.ovsnap`, and `import_row_receipt` never require an ID rewrite.
  - **Folders and Sends** are online-only and always use server-assigned IDs directly.
- **Exact wire revision identity.** `RevisionTimestamp` preserves the raw server ISO-8601 string alongside a chronological ordering key (`epochNanoseconds`) so mixed fractional precision and timezone offsets never cause false concurrency mismatches or ordering drift.
- **Core tables (Schema 11):**
  - Account & routing: `server_profile`, `account_binding`, `account`, `account_session`, `app_preference`, `removal_cleanup`.
  - Vault inventory: `cipher`, `cipher_blind_index`, `folder`, `organization`, `collection`, `attachment`, `send`, `send_cache_state`, `account_equivalent_domains`, `recent_use`, `generator_history`, `ssh_agent_public_identity`.
  - Sync & offline delivery: `sync_state`, `outbox`, `command_attempt`, `entity_binding`, `file_upload`, `upload_chunk`, `unverified_send_file`.
  - Projections & transfer receipts: `vault_revision`, `projection_cursor`, `published_credential_identities`, `passkey_import_receipt`, `import_folder_receipt`.

---

## 5. Sync, Offline Queue & Conflict Handling

### Online-Only vs Offline-Queued Operations

| Domain | Mode | Local Persistence |
| :--- | :--- | :--- |
| **Ciphers** (create, edit, trash, restore, archive, unarchive, delete, collection update) | **Offline-first** | Committed atomically to `cipher` + `cipher_blind_index` + `outbox` before network delivery. |
| **Folders** (create, rename, delete, bulk import folder creation) | **Online-only** | Direct `BitwardenAPIClient` call; local `folder` cache updated on confirmation (import folders also record `import_folder_receipt` for idempotent resume). Fails closed with `.offline` when disconnected. |
| **Text Sends** (create, update, remove password, delete) | **Online-only** | Direct `BitwardenAPIClient` call; local read-only `send` cache updated on confirmation. Fails closed with `.offline` when disconnected. |
| **Attachments & File Sends** | **Staged binary recovery** | Ciphertext chunks (≤ 512 KiB) staged in `file_upload` / `upload_chunk`; reservation and binary upload tracked separately by `FileUploadRecovery`. Ambiguous file Send outcomes remain `.publishUncertain` until confirmed. |

### Pull Authority & Delivery Safety

- **Scope-verified pull (`SyncEngine+Pull`).** Every `/api/sync` response is validated for completeness (missing, null, malformed, or continuation-paged scopes suppress omission-based deletions and clear the global revision shortcut so the next sync fetches full state). Top-level unknown item/login fields mark the local cipher read-only rather than risking lossy rewrites.
- **Cipher-only FIFO outbox (`OutboxStore` + `CommandAttemptStore` + `SyncEngine+Outbox`).** Commands for a given cipher execute strictly in FIFO order; unattempted consecutive updates perform minimal lossless tail coalescing while preserving the original pre-head ancestor (`last_known_revision_date` and `base_payload_json`).
- **Claim-before-POST & bounded uncertain-create verification (R21).** Before dispatching `POST /api/ciphers`, the writer atomically marks `.unconfirmedCreate`. Definite pre-connect transport errors revert to pending; ambiguous failures never blindly re-POST and instead reconcile on a clean full pull via exact ciphertext matching. Consecutive inconclusive verification pulls back off exponentially (`2, 4, 8, 16, 32, 64, 128s`) and park after 8 rounds on `command_attempt`.
- **Fail-closed conflict detection & R17 lifecycle ancestors.** Before flushing queued cipher updates or deletes, `SyncEngine` compares the fresh server snapshot against the head command's `lastKnownRevisionDate` and pre-head lifecycle ancestor (`deletedDate` / `archivedDate` stored in `basePayloadJSON`, preventing false conflicts on offline `edit → trash` or `edit → archive`). Any remote revision advance, revoked edit permission, lifecycle divergence, or remote deletion parks `.updateConflict` / `.deleteConflict` for explicit **Use Server** or **Keep Local Copy** resolution — there is no silent last-write-wins overwrite and no automatic 3-way merge.
- **Real-time push (`SignalRClient` + `RealtimePushCoordinator`).** Single-cipher push notifications trigger `syncSingleCipher` with `SyncOutcome.isIncremental = true`, keeping push updates isolated from full-sync status and timestamps (R24).

---

## 6. In-Memory Search & Overview (`InMemoryVaultIndex`)

- **Zero disk footprint.** `InMemoryVaultIndex` replaces the former secondary SQLCipher FTS5 database with an unlocked per-account `[String: CipherSearchIndexEntry]` index stored inside `AccountEngine`.
- **Strict allowlist.** Documents are extracted exclusively through `SearchIndexDocumentBuilder`, indexing only non-secret fields (title, folder/org names, usernames, URIs, card brand/last-4, non-sensitive identity fields, SSH key fingerprint/comment, visible custom fields, and ordinary notes when `reprompt == 0`). Passwords, TOTP seeds, CVVs, full card numbers, SSN/passport/license numbers, SSH private keys, hidden fields, and reprompt-protected notes are never indexed.
- **Lazy build & incremental refresh.** The index builds lazily on the first unlocked query and synchronizes against `VaultDatabase.committedSearchRevision(accountID:)` using per-cipher `contentHash` diffs so only changed ciphers are decrypted.
- **Query capabilities.** Supports all `VaultScope` cases (`.active`, `.archived`, `.trashed`, `.all`), type/folder/organization/collection/favorite/TOTP/passkey filters, deterministic sorting, case- and diacritic-folded substring/CJK/1–2-character relevance ranking, revision-bound pagination, and `VaultOverview` counts.
- **Lifecycle wipe.** Wiped immediately on lock, sign-out, account removal, relocation, or session lease change.

---

## 7. AutoFill Extension, External Projections & SSH Agent

- **Revision-driven `ProjectionCoordinator`.** Each SQLCipher write transaction atomically advances per-target required revisions in `vault_revision` (`autofillSnapshot`, `autofillRecents`, `sshIdentities`, `osCredentialStore`). `ProjectionCoordinator` coalesces concurrent reconcile requests per account into a single-flight execution plus at most one trailing pass and advances `projection_cursor` only after a target confirms durable publication.
- **Atomic `.ovsnap v3` AutoFill snapshots (`AutoFillSnapshotStore`).** The host writes a single immutable AES-256-GCM encrypted `base-<gen>.ovsnap` file per publication (sorted blind-index array, 64 KiB encrypted data pages, per-file HKDF subkey, Keychain monotonic anti-rollback watermark) with two-generation lock-free GC so in-flight extension readers never need POSIX file locks. Recent-use order updates write only the tiny `< 8 KiB` `recents.ovrec` sidecar bound to the active snapshot generation.
- **Zero-SQLCipher extension reading & handoff.** `OpenVaultAutoFill.appex` verifies an active `LockFreeAutoFillLease` (multi-account aware, supporting active-session and biometric modes), opens `.ovsnap` read-only via `VaultReader`, and resolves Passkey/password matches without SQLCipher or networking. New password or Passkey saves staged by the extension are sealed into unique-UUID P-256 ECIES envelopes in `AutoFillEventInbox` and drained idempotently by the host (`passkey_import_receipt`) on foreground launch or iOS `BGProcessingTask`.
- **System QuickType identity store.** `MultiAccountIdentityCoordinator` + `CredentialIdentityPublisher` serialize `ASCredentialIdentityStore` updates across accounts using persisted `published_credential_identities` so updating one unlocked account preserves locked sibling accounts' system AutoFill suggestions.
- **macOS SSH Agent (`SSHAgentServer`).** Optional sandbox-native Unix socket agent inside the macOS host serving SSH key identities from `VaultKeyring` with serialized approval prompts, `session-bind@openssh.com` verification, SHA-2 RSA enforcement, read-only surface, and automatic `SSHApprovalCache` wipe on vault lock.

---

## 8. Sync Status & UI Architecture

- **Concrete status reduction (`SyncStatusReport`).** `SyncStatusReport.reduce(_:)` deterministically maps concrete inputs (`lastOutcome`, `lastSyncAttemptFailed`, `pendingCommands`, `fileUploads`, `rescanRequired`, `autoFillInbox`, `statusReadFailed`) into a `SyncStatusHeadline` (`.accountKeyChanged`, `.syncFailed`, `.deliveryInterrupted`, `.needsReview`, `.partialSync`, `.refreshRequired`, `.waitingToSync`, `.checkingStatus`, `.upToDate`) and per-row `PendingDeliveryReason` classifications.
- **Execution fencing & push isolation (`SyncStatusViewModel`).** Monotonic `syncExecutionSequence` and `inFlightSyncCount` prevent stale/overlapping sync completions from clobbering newer state. Starting a full or manual sync synchronously clears `lastOutcome` before awaiting network I/O so stale green badges cannot flash during a retry (R20). Incremental push outcomes (`isIncremental == true`) never overwrite `lastOutcome`, `lastSuccessfulPullAt`, or `lastSyncAttemptFailed` (R24).
- **Presentation & UI.** `SyncStatusPresentation` maps `SyncStatusReport` to badges, summary copy, Settings badges, and VoiceOver announcements. `SyncStatusScreen` presents Sync Now / Full Sync controls alongside cards for conflicts (Use Server / Keep Local Copy), pending file uploads (Retry with reprompt / Discard local copy), pending outbox items, and AutoFill handoff imports.

---

## 9. Transfer, Homelab Networking & Server Relocation

- **Resumable vault import.** Supports Bitwarden JSON, password-protected encrypted JSON, Bitwarden/browser/Apple Passwords CSV, 1Password 1PUX, and Credential Exchange JSON (CXF). `TransferImportRunner` validates record limits and destination ownership, creates new folders online via `createImportedFolder` (`import_folder_receipt` replay protection), and commits personal ciphers in bounded local transactions (≤ 250 items) guarded by `import_row_receipt` and durable file checkpoints.
- **Single-pass personal export.** `TransferExportService` re-verifies the master password and session lease, loads active personal folders and non-trashed personal ciphers in one SQLCipher read, decrypts and encodes via `TransferEngine.exportVault` (`bitwardenJSON`, `bitwardenEncryptedJSON`, `bitwardenCSV`), scrubs intermediate plaintext buffers, and writes atomically (`O_EXCL | O_NOFOLLOW`, `0600`, backup-excluded, iOS `FileProtectionType.complete`) through `TransferExportStagingRegistry`. Staged files are single-owner and automatically unlinked on release, cancellation, lock, sign-out, account removal, or startup sweep.
- **Self-hosted Homelab networking.** Each account profile supports custom base/identity/API/notifications/icons URLs, custom root CAs, SPKI pins, mTLS client certificates, and custom headers. Secret values are staged in an inactive host-private Keychain slot and activated atomically via a versioned SQLCipher preference. Website icons are strictly opt-in (`showWebsiteIcons = false` by default).
- **Explicit server relocation.** Moves a single unlocked, settled account (or one with only unattempted personal cipher creates) to a new server URL after a 5-minute preview, provisional login, cryptographic subject/key match verification, and read-only inventory/revision coverage check, cutting over the account binding and network profile in one SQLCipher transaction with zero network I/O inside the transaction.

---

## 10. Verification & Build Pipelines

- **Unit & integration suite:** `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --disable-automatic-resolution` (17 test products covering crypto, FIDO2, protocol, generators, keyring, security bridge, reader, storage, sync, core, transfer, audit, SSH agent, ViewModels, design system, and UI).
- **Static & live security boundary checks:** `./Scripts/verify-security-boundaries.sh` (and `--app /path/to/OpenVault.app` for live signed `codesign` entitlement inspection). Enforces zero `temporary-exception.*` entitlements, zero-SQLCipher / zero-network AutoFill extensions, redacted `VaultCoreServicing`, thin UI shell isolation, and process-private Keychain configuration.
- **Live Vaultwarden interop:** `./Scripts/test-integration.sh` against a disposable Vaultwarden container (default `1.37.5`, synthetic accounts only).
- **Signed distribution builds:** `./Scripts/export-macos.sh` (local install or Developer ID archive/notarize/staple) and `./Scripts/build-ios.sh` (Simulator, connected device, or distributable `.ipa`).
- **UI regression:** `./Scripts/test-ui-regression.sh` (macOS offscreen Light/Dark captures + iPhone/iPad XCUITests).

---

## Historical Design Records

These documents are preserved as historical decision and verification logs; where earlier proposals differ from this file, this file and [V5_SIMPLIFICATION.md](V5_SIMPLIFICATION.md) reflect the active codebase:

- [v5 Simplification Record (Option C + Follow-Up Slimming)](V5_SIMPLIFICATION.md) — Completed simplification decisions and commit map.
- [Implementation Evidence Log](V5_EVIDENCE.md) — Chronological test runs, review findings, and verification records.
- [Vaultwarden Interoperability Matrix](V5_INTEROP.md) — Tested server versions and operation coverage.
- [v5 Contract](ARCHITECTURE_V5.md), [Convergence Plan](V5_CONVERGENCE.md), [Consistency Hardening](V5_CONSISTENCY.md), [Delivery Gates](V5_DELIVERY.md), and [v4 Redesign Spec](ARCHITECTURE_V4_REDESIGN.md) — Archived earlier design proposals.
