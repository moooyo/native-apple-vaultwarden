# OpenVault v5 Simplification Plan (Option C)

**2026-12-15 · Completed engineering record · Personal password manager scope (≤ 5,000 items).**

OpenVault is a personal native Apple client backed by a self-hosted Vaultwarden server. This plan supersedes the cancelled host schema 12 design (`V5_SCHEMA_12`, `V5_STORAGE_DECISION`, `V5_BUSINESS_SEMANTICS`) and simplifies the architecture around real personal-vault needs without weakening cryptography, credential isolation, or data-loss protection.

## Core Decisions

1. **Stay on host schema 11.** Cancel host schema 12 along with its external HMAC commit witness, quiescent copy-on-inspect WAL admission, 4-layer 5-table slot/version lineage, standalone resolution-receipt table, 8-scope coverage proofs, verification-obligation scheduler, and 7-stage conversion state machine.
2. **Replace the second SQLCipher FTS5 search database with an in-memory unlocked index.** Keep `SearchIndexDocumentBuilder`'s strict security allowlist (never cache passwords, TOTP, CVV, private keys, hidden fields, or reprompt-protected notes). Decrypt summaries once on unlock, apply incremental per-cipher updates on local edits and sync commits, and wipe on lock/sign-out/account removal. Remove `SearchIndexStore`, `SearchCoveragePlan`, `VaultReadPool`, `DirectBrowseStore`, and `SearchRecovery*` degraded-browse state machines.
3. **Keep offline queueing for Ciphers only.** Sends and Folders become online-only direct server operations backed by a read-only local cache. Offline Send creation/editing/folding (R16), pending Send overlay blocking deletions (R18), Send revision shortcut gaps (R23), and offline Folder conflict resolution (R19) are eliminated by design.
4. **Remove general outbox suffix folding.** Keep a straightforward FIFO queue for Cipher mutations. Avoid lossy multi-operation folding algebras (`OutboxSuffix`).
5. **Preserve genuine safety fixes.** Keep exact wire `RevisionTimestamp` preservation, AutoFill snapshot/inbox isolation, `ProjectionCoordinator` for external OS/AutoFill/SSH projections, and `NonCooperativeWorkerPool` for KDF/crypto/transfer work.

## Three-Stage Execution Plan

### Stage 1 — Plan Convergence and Prototype Cleanup
- Record this simplification plan and update repository documentation links.
- Remove the obsolete Schema 12 prototype and benchmark test files (`V5StorageGate*`, `Schema12*`, `RevisionOrderCost*`, `RevisionOrderScale*`) and superseded Schema 12 planning documents.
- **Exit gate:** `swift test --disable-automatic-resolution` and `./Scripts/verify-security-boundaries.sh` pass cleanly.

### Stage 2 — In-Memory Unlocked Index (Remove FTS5 Search DB)
- Implement `InMemoryVaultIndex` in `VaultCore` using the existing `SearchIndexDocumentBuilder` allowlist, supporting all `SummaryQueryRequest` filters, scopes, sort orders, keyset/offset pagination, `VaultOverview` aggregation, and case/diacritic-folded substring + CJK + short-token matching.
- Load per-account index on unlock (or lazily on first unlocked query), update incrementally when ciphers/folders/organizations/outbox change, and clear immediately on lock, sign-out, removal, or relocation.
- Remove `SearchIndexStore`, `SearchCoveragePlan`, `VaultReadPool`, `DirectBrowseStore`, `SearchRecovery` degraded-browse UI/protocols, and `search-indexes/` derived database creation/keys.
- Update `VaultListViewModel`, `SyncStatusViewModel`, `SyncStatusReport`, and iOS/macOS views to remove search-rebuilding/degraded-browse branches.
- Replace FTS5-internal test suites with focused behavioral tests for `InMemoryVaultIndex` (allowlist enforcement, CJK/short-token/substring relevance, filtering/sorting/pagination, incremental updates, lock wipe).
- **Exit gate:** Full SwiftPM test suite, `./Scripts/verify-security-boundaries.sh`, and unsigned macOS + iOS Simulator builds pass.

### Stage 3 — Online-Only Sends/Folders and Remaining Hardening
- **Sends online-only:** Execute Send create, update, remove-password, and delete directly against Vaultwarden; update local `send` cache on success; return an offline error when disconnected. Remove Send outbox enqueue/dispatch/folding/overlay paths (closes R16, R18, R23).
- **Folders online-only:** Execute Folder create, rename, and delete directly against Vaultwarden; update local `folder` cache on success. Remove Folder outbox enqueue/dispatch/reconciliation/conflict-resolution paths (closes R19).
- **Remove general suffix folding:** Remove `OutboxSuffix` multi-operation reduction for Cipher outbox rows (keep FIFO delivery; at most coalesce consecutive unattempted updates only when ancestor fidelity is preserved, or deliver FIFO directly).
- **Fix R17 (Cipher lifecycle ancestor):** Add `deletedDate` and `archivedDate` to `OutboxCipherPayload` in `encodeBaseOutboxPayload(from:)` and compare remote state against the head command's pre-head ancestor rather than the latest local working row.
- **Fix R20 / R24 (Sync status isolation):** Order executions monotonically per account (`executionID`) and separate full-inventory sync outcomes from incremental/single-item push outcomes so retries cannot flash green early and narrow pushes cannot advance `lastFullSyncAt` or clear broader failures.
- **Fix R21 (Bounded uncertain-create verification):** Cap automatic verification checks on `command_attempt` (`uncertain` state) to 8 rounds with exponential backoff (`2, 4, 8, 16, 32, 64, 128s`), then park with an outbox issue instead of polling every 2 seconds indefinitely.
- **Lightweight database open guard:** Check `user_version` on `.readOnly` opens as well as `.readWrite`, open existing stores on reopen without `SQLITE_OPEN_CREATE`, remove the iOS resume create-on-missing fallback, and fail closed on unknown/future schema versions before running persistent PRAGMAs or migrations.
- **Exit gate:** Full SwiftPM test suite (with new targeted regressions for R17, R20/R24, R21, online-only Send/Folder, and open guard), `./Scripts/verify-security-boundaries.sh`, and unsigned macOS + iOS Simulator builds pass.

## Follow-Up Simplifications (Completed — 2026-12-15)

After Stages 1–3 landed, five additional internal over-engineering layers built for 20k-item enterprise scale were removed without weakening cryptography, credential isolation, or conflict safety:

1. **Dead offline-Send & stale UI string cleanup (`7d674d3`):** Collapsed `SendStore` to a ~195-line read-only cache, removed `.send` outbox flush/reconciliation branches, narrowed `SendPublicationState` to `.published` and `.publishUncertain`, removed unreachable `SyncStatusHeadline.localRepairNeeded`, and removed 26 obsolete `Localizable.xcstrings` entries.
2. **Online-only bulk import folders & Cipher-only outbox (`ab44c2a`):** Replaced offline folder staging in `VaultCore+Transfers` with replay-safe online `createImportedFolder` (backed by `import_folder_receipt`), removed `OutboxFolderPayload`, `OutboxOpType.removePassword`, `flushFolder*`, `folderCreateMatches`, `finalizeFolderOutboxWrite`, `FolderKind`/`SendKind` bindings, `missingParentFolder`, and `checkMetadataHeads` / `hasSendEvidence`.
3. **AutoFill snapshot `.ovdel` delta overlay & `projection_change` journal removal (`34e4369`):** Replaced `.ovdel v3` delta segments, compaction policies, reader overlay merging, and bounded `projection_change` journals with direct single-file atomic `.ovsnap v3` publishing (preserving two-generation lock-free GC and `recents.ovrec`).
4. **3-way encrypted cipher merge removal & `NonCooperativeWorkerPool` slimming (`34e4369`):** Removed `CipherThreeWayMerger`, `SyncEngine+ConflictResolution`, and `applyMergedCipherOutbox` (concurrent remote edits fail closed to `.updateConflict` for explicit Use Server / Keep Local Copy resolution while preserving R17 pre-head lifecycle ancestor comparison), and simplified `NonCooperativeWorkerPool` from a 640-line multi-lane fair scheduler to a ~150-line lock-bounded GCD worker pool.
5. **Streamlined `SyncStatus` stack & single-pass personal export:** Removed `SyncStatusSamplingServicing`, `ProjectionHealthServicing`, 6-source `SyncStatusObservation` wrappers, and `unavailableSourcesCard`/`localPublicationCard` in favor of concrete `SyncStatusReport` reduction (preserving R20/R24 fencing and all user actions); replaced 20k-item paged cursor / snapshot-restart streaming export with single-pass read → decrypt → encode → atomic `0600` staged file export.
