# OpenVault Architecture

OpenVault is a native Swift 6.2 client for self-hosted Vaultwarden and Bitwarden-compatible servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**.

This is an implementation overview, not a release certificate. See the [v4 design record](ARCHITECTURE_V4_REDESIGN.md), [v5 contract](ARCHITECTURE_V5.md), [delivery gates](V5_DELIVERY.md) and [observed results and open work](V5_EVIDENCE.md).

**Convergence.** See the [original findings](V5_EVIDENCE.md#convergence-review--2026-12-14), [convergence plan](V5_CONVERGENCE.md) and [version-specific interoperability matrix](V5_INTEROP.md). R8–R10 now have permanent regression tests. The [post-convergence review](V5_EVIDENCE.md#post-convergence-review--2026-12-15) found exceptions involving in-flight successors, search coverage, status reads and scope isolation. The [K–Q decision record](V5_CONSISTENCY.md) defines R11–R15. See [qualification evidence](V5_EVIDENCE.md#consistency-hardening--2026-12-15) for the tested scope and remaining gates.

**Open findings.** The [review of `0fe8668`](V5_EVIDENCE.md#business-semantics-review--2026-12-15) found exceptions in composed edits, Send application, conflict actions, request ordering, retry pacing and import costs. In particular, an offline Send edit can lose the intended protection setting. The [second review](V5_EVIDENCE.md#second-edition-review--2026-12-15) also distinguishes account revision checks from scope freshness and incremental events from full pulls. The [second-edition R–Y plan](V5_BUSINESS_SEMANTICS.md) specifies R16–R24 and I11–I15; these are not yet verified fixes.

**Database versions.** The running host still uses schema 11 and search uses 5. The [storage decision](V5_STORAGE_DECISION.md) reserves host 12 for four durable facts required by the second edition. The [implementation plan](V5_SCHEMA_12.md) separates isolated development, fresh-store activation and installed-data decisions. Only isolated tests exercise the candidate structures; the host 12 reader and installed-store conversion are not implemented.

**Revision identity.** The host retains the original [wire timestamp](../Sources/VaultPrimitives/Protocol/RevisionTimestamp.swift) through cache rewrites, command preparation, acknowledgements and conflict checks. Dates used for presentation are not concurrency tokens. The host orders mixed precision and offsets with a separate chronological key, including the direct-browse cursor. This [fix and storage review](V5_EVIDENCE.md#revision-fidelity-and-storage-review--2026-12-15) requires no database migration and does not certify account-marker freshness.

## Ownership and recovery

**Accounts.** The host allocates a local account for a profile and server subject. Profiles are currently matched on normalized base, identity and API URLs. Changing that tuple selects a different profile; there is no implicit move of pending work. The host stages private network settings in the inactive Keychain slot, reads them back, then switches a versioned SQLCipher preference. Missing or mismatched required secrets stop configuration loading. Signing out revokes access but retains encrypted data. Removing a settled account rechecks its session, revision, inbox, unfinished imports and uploads, then records cleanup work before deleting the binding.

**Explicit relocation.** A five-minute local preview binds one active, unlocked account to a normalized destination, the source session and revision, and a snapshot of pending work. Only personal item and folder creates without unresolved attempts may follow. Other mutations, uploads, incomplete imports and staged or quarantined extension events block the switch. Ordinary sign-in never enters this path. After explicit approval, a provisional password login (with 2FA if needed) uses only new network settings. The destination must match the original subject, email, protected user key and unwrapped user key. A read-only sync checks coverage and revision dates without applying remote deletions. The user must trust the reviewed endpoints before sending login data; continuity checks are not proof of server ownership.

The writer rechecks the preview before fencing the old lease. One SQLCipher transaction switches the binding, account, session and network version, clears the sync watermark and resets independent AutoFill. A shared profile splits only the selected binding. No transaction spans remote I/O. A durable cleanup marker lets the next sign-in or unlock reopen the retained inbox and erase the inactive Keychain slot using the committed configuration pointer. An interrupted cutover can leave the account locked and require reauthentication, not an automatic retry of the move.

**Writes.** The host has one SQLCipher writer. Personal item writes, their blind indexes, queued requests, applicable import receipts and projection change records share a transaction. Nested savepoints restore revision bookkeeping on rollback. Schema 11 keeps local item, folder and text Send IDs as permanent working keys. A server acknowledgement inserts an immutable `entity_binding` scoped by account and entity type, updates the confirmed base and consumes the command in one transaction. A later edit retains its body and target. A pending deletion binds the target without restoring the item. Local references in folders, commands, attachments, recent use, blind indexes, search, AutoFill snapshots and import receipts do not need an ID swap. A short delivery window allows fast acknowledgements to share the refresh. A stalled request does not hold the writer. Acknowledgements are checked against the dispatch attempt and signed-in session. Unknown creates are not automatically posted again. Recovery conservatively parks interrupted updates and deletes for review.

**Command ownership.** A claim freezes the operation, encrypted body, target, parent and ancestor. The [suffix reducer](../Sources/VaultCore/Storage/OutboxSuffix.swift) only sees an editable tail. A known non-effect can be retired in favor of a new command with a fresh identity and the same retry floor; an ambiguous request cannot. A successful receipt must consume the matching attempt in the same writer transaction. A conflicting head and its successor can require separate review. A collection change waits for verified membership and permissions, and never updates working access before confirmation.

**Protocol IDs.** A remotely discovered object can use the original server ID as its implicit local key. A local create has no confirmed remote target until its response or a unique, clean reconciliation. Translate folder references and mutation targets at dispatch, and translate incoming rows before comparing pending work or inferring deletions. A remote ID colliding with an unrelated reserved local key is a conflict, not permission to merge. Uncertain echoes remain deferred when matching is ambiguous. Profiles, accounts and entity types have separate namespaces. A binding can outlive the working row so queued deletions still have a destination. A previously remapped development store needs a separately approved conversion; schema 11 rejects that case without replacing the store.

**File transfers.** The upload journal introduced in schema 10 stages the protocol ciphertext in SQLCipher chunks of at most 512 KiB. The host records a job as ready only after checking its byte count and chunk sequence. The journal excludes source paths, signed upload URLs, plaintext passwords and unwrapped keys. An opaque proof encrypted under the account key checks that an unlocked account still owns the job. Reopening removes only unaccepted staging rows. Signing out retains accepted jobs; an unsettled job blocks removal.

The host records reservation and binary dispatch separately before network I/O. A definite pre-connect failure permits manual continuation from the last safe step. A prior direct reservation must still match the remote owner and encrypted file metadata before upload. A protected attachment requires a new reprompt on resume. A response lost during attachment upload requires a unique matching attachment and a byte-for-byte comparison with downloaded ciphertext. A file Send listing alone never proves binary upload. Unknown Send outcomes remain blocked, including after explicit local discard; the user can still revoke the remote Send separately. Azure URLs are used in memory only. There is no partial-byte transport resume, automatic retry of ambiguous POSTs, or automatic remote deletion after upload failure.

**Publishing.** Each account has a publication coordinator. The snapshot and system suggestion targets use compacted per-entity changes or a rebuild marker. Only a successful publication acknowledges the captured high-water mark. System suggestion updates are serialized across accounts. The encrypted AutoFill base and delta format has separate compaction limits: by default 16 segments, 512 KiB, 256 changed entries and a 15% ratio for bases at least 64 KiB. Extension events are staged separately from remote delivery. Foreground recovery is required when iOS does not grant background execution.

**Search and recovery.** The encrypted search database is disposable. Content hashes, CJK postings, trigram FTS5, bounded first-page selection and query/revision-bound cursors support browsing and search. An account has one index worker shared across scenes, not an external publication cursor. The worker reads encrypted items in batches of 250, reports progress, and verifies source revision, generation and row coverage before marking the index ready. Lock, sign-out and background suspension cancel the worker. A failed pass stays unavailable until an explicit retry or a new session.

The interactive list can read directly from SQLCipher while that worker runs or after a failure. It filters by scope and metadata, orders by descending revision date and ascending ID, and decrypts only the requested page or bounded overview previews. A direct cursor cannot continue an indexed query, and a cursor from an earlier index handle cannot silently resume against a replacement. Text queries wait for indexed results; there is no plaintext search cache or unfiltered substitute for a search. Callers requiring complete indexed results use the separate blocking API.

**Bulk work.** Import planning checks record sizes and destination ownership. The runner limits transactions by rows and estimated bytes, and compares checkpoints with durable receipts. Parsing the bounded source still uses memory. Personal export pins the session, mapping and source revision, then reads up to 64 rows and 2 MiB of encrypted data per page. Folder metadata is bounded separately. The host stages a protected file for the platform save picker and releases it on completion, cancellation or teardown. Plain JSON and CSV stream; password-protected JSON requires whole-document encryption with explicit size limits. Page metrics are not process memory measurements.

## Sync decisions and recovery

**Pull authority.** The [pull reconciler](../Sources/VaultCore/Sync/SyncEngine+Pull.swift) distinguishes missing, null, malformed, paged and complete inventories. The [writer](../Sources/VaultCore/Storage/SyncCommitStore.swift) checks scope evidence before allowing replacements or omission deletes. A rejected or incomplete pull leaves no global revision shortcut; the next sync must fetch data even at an unchanged server revision. This uses the existing global watermark, not additional per-scope watermarks. Top-level item and login fields outside the modeled set and known server metadata make the item read-only. This is not recursive coverage of every nested protocol extension.

**Dispatch evidence.** A complete pull and a safe operation are different facts. The [claim policy](../Sources/VaultCore/Sync/DeliveryEvidence.swift) checks the initiating permit and current input in the writer. A partial inventory may authorize an independently verified personal operation but never supplies an absent target, an inferred organization right or a global watermark. A fast local save cannot clear the durable rescan obligation. Incomplete evidence defers work without allocating an attempt. Unknown creates require separate reconciliation, not a retry of the POST.

**Session and route.** The host binds sync work to the originating lease, profile, subject and versioned network configuration. Full and incremental writes, key-change parking, merge results, attempt transitions, conflict review and upload receipts check their context in the writer. Background resume renews the generation for still-unlocked accounts. A replacement writer recovers interrupted claims without relying on an app restart. A changed wrapped key is a reason to pause, not proof of a different unwrapped key.

**Scheduling.** The [account supervisor](../Sources/VaultCore/Sync/AccountSyncSupervisor.swift) combines compatible requests still waiting to start. A hint arriving during an active pull requires a later pass. A separate network gate leaves local commits available during remote I/O. The host admits up to four delivery lanes, at most two for binary work and one of each kind per account. Commands within an account remain serial. A timer only wakes the scheduler: the writer checks the deadline, command snapshot, predecessor and parent folder in the claim transaction. One unresolved entity need not stop other entities. A committed pull can report interrupted delivery, and neither result acknowledges OS publication.

**Derived coverage.** Search has a durable required source revision distinct from the external target cursors. Folder changes, pending issue changes and organization access changes invalidate affected readers at commit; recent-use-only transactions do not force search backfill. A cold external target needs a complete base before deltas. The host publishes only committed revision numbers to the cross-account read fast path; rollback and close do not expose uncommitted coverage.

The [search planner](../Sources/VaultCore/Storage/SearchCoveragePlan.swift) compares the host applied prefix with the derived source stamp, materialization and index revision. A notification is a wake-up, not an assertion about coverage. The host records a bounded set of changed local IDs or a rebuild marker in the write transaction. An interrupted cross-store commit cannot authorize reads from the wrong generation.

**Status.** The [status reducer](../Sources/VaultCoreAPI/SyncStatusReport.swift) distinguishes loading, unrequested and unavailable observations from a known empty result. The host checks sample freshness after reading independent sources. Settings, the status view and handoff feedback cannot infer complete synchronization from a clean pull alone. A status retry reads evidence; it does not replay a mutation.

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
| **`VaultAutoFillEngine`** | `VaultPrimitives` | Least-privilege security substrate with **zero SQLCipher** and **zero network**: multi-account `VaultKeyring`, Data Protection `KeychainBridge`, Core-private `SessionTokenStoring` (`KeychainSessionTokenStore` with `HomelabSecretBundle`), multi-account `LockFreeAutoFillLease` & 4-slot `ConditionalPasskeyUpgradeTicketStore`, `.ovsnap v3` Base + Delta `AutoFillSnapshotStore`, `recents.ovrec`, unique-UUID P-256 ECIES `AutoFillEventInbox`, and streaming `VaultReader`. |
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
- **Release gates:** [G1–G6](V5_DELIVERY.md#7-release-evidence-and-commands) separately cover build boundaries, durable recovery, independent interoperability, scale, product workflows and signed distribution. A repository check or unsigned build does not verify signed entitlements or qualify a release.
