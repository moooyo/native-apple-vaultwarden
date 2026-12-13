# OpenVault Architecture v3 Phased Implementation Plan

Status: Implemented & Verified (Phases 0–4 Complete)  
Date: 2026-12-13  
Specification: [ARCHITECTURE_V3_REDESIGN.md](ARCHITECTURE_V3_REDESIGN.md)  
Current Architecture: [ARCHITECTURE.md](ARCHITECTURE.md)

This document records the five gated execution phases (**Phase 0 – Phase 4**) used to deliver OpenVault Architecture v3. All five phases have been implemented and verified across the consolidated 6-module SwiftPM layout, nested `OpenVaultCore.app` Mach Agent, SQLCipher FTS5 search, anti-rollback `.ovsnap v2`, unified `VaultUI`, and signed macOS/iOS distribution pipelines.

```text
Phase 0: P0 Triage (4 parallel tracks, zero layout churn)
   │
   ▼
Phase 1: @CoreRPC Swift Macro IPC + SMAppService Mach Agent Core
   │
   ▼
Phase 2: Per-Account FSM + SQLCipher FTS5 + Incremental Sync + Homelab Network
   │
   ▼
Phase 3: Anti-Rollback .ovsnap v2 + Hardened Crypto + Bitwarden Protocol Interop
   │
   ▼
Phase 4: 6-Module Convergence + Unified VaultUI + Packaging + 4-Gate CI
```

---

## Phase 0 — P0 Security, Data-Loss & Crash Triage (No Module Restructuring)

**Goal**: Eliminate all confirmed high-severity security regressions, silent data-loss races, memory blowups, and broken build scripts on the existing 18-target layout before starting structural migrations.

All four tracks below touch disjoint code areas and can run **in parallel**:

### Track 0A — Storage, Sync & AutoFill Correctness
- **iOS Backup Exclusion & SQLCipher Open Order**:
  - Mark the private database directory and SQLCipher files (`openvault.sqlite`, `-wal`, `-shm`) with `isExcludedFromBackup = true` across `Sources/VaultStorage/VaultDatabase.swift`, `App/iOS/App/IOSCompositionRoot.swift`, and `App/macOS/CoreService/CoreServiceCompositionRoot.swift`.
  - Re-apply `0o600` POSIX permissions and `.completeUntilFirstUserAuthentication` after initial WAL creation.
  - Move `sqlite3_key` to execute strictly as the first call after `sqlite3_open_v2` (before `PRAGMA busy_timeout`).
- **Fail-Closed 3-Way Sync Merge & Schema Integrity**:
  - In `Sources/VaultSync/SyncEngine.swift`, fix the `applyMergedCipherOutbox` CAS-failure fallthrough so a concurrent local edit retries merge or parks `.updateConflict` instead of issuing an unconditional `PUT` overwrite; make missing/unparseable `lastKnownRevisionDate` fail closed to `.updateConflict`.
  - In `Sources/VaultStorage/SchemaMigrations.swift` and `CipherStore.swift`, migrate `attachment` to `PRIMARY KEY(account_id, cipher_id, id)` and ensure `deleteFolder` clears `outbox.folder_id` across *all* outbox rows (including parked conflict rows).
- **`ASCredentialIdentityStore` Reliability**:
  - In `Sources/VaultSync/CredentialIdentityPublisher.swift`, prevent cold-launch incremental mutations from calling `replaceAll([singleItem])` before an initial full sync completes.
  - Advance in-memory diff caches only when `ASCredentialIdentityStore.shared.state().isEnabled == true` and OS calls succeed without throwing.
- **SignalR Snapshot Publishing & AutoFill Memory Triage**:
  - Call `publishAutoFillSnapshotBestEffort` after SignalR-triggered syncs in `Sources/VaultCore/RealtimePushCoordinator.swift`.
  - Remove `snapshot.allActiveCiphers()` calls in `Sources/VaultReader/VaultReader+DiscoveryAndFill.swift` and `VaultReader+SaveAndTextInsert.swift`, replacing them with `forEachCipherPage` streaming scans.
  - Track and persist `StagedPasskeySignCount` for un-drained staged passkey assertions in `Sources/VaultReader/VaultReader+Passkeys.swift`, and remove the main-thread `DispatchSemaphore.wait` in `App/AutoFill/CredentialProviderViewController.swift`.

### Track 0B — Cryptography Concurrency & Wire Codec Performance
- **True Multi-Core Decryption**:
  - In `Sources/VaultCrypto/SymmetricCrypto.swift`, narrow `ErasableBuffer`'s `Mutex` hold to copying the 64-byte key into a stack `InlineArray<64, UInt8>`, release the lock immediately, perform `CCCrypt` + `HMAC<SHA256>` lock-free, and zero the stack buffer in `defer`.
- **Temporary `XPCBinaryCodec` O(N²) Fix** *(until deleted in Phase 1)*:
  - In `Sources/VaultCoreAPI/XPCBinaryCodec.swift`, move `storage = .null` before mutating arrays/dictionaries in `setKey` and `appendElement` to eliminate Copy-on-Write reallocation storms.
- **Erased-Key Fail-Closed Guards**:
  - Make `BlindIndexKey.token` throw `CryptoError.keyErased` instead of returning empty `Data()`, and switch `SymmetricCryptoKey.==` / `BlindIndexKey.==` to `withLiveSpan` so erased keys never compare equal.

### Track 0C — macOS Lock Lifecycle, UI Regressions & Build Scripts
- **Zero Spurious Core Respawn & Quit/Crash Lock Teardown**:
  - In `App/macOS/App/MacAppState.swift`, stop calling `settingsModel.loadStatus` during `.locked` phase transitions (render locked UI from the atomic `LockResult` snapshot).
  - In `App/macOS/CoreService/main.swift`, unconditionally run `shutdownForLock()` + `exitProcessOnce()` inside `invalidationHandler` when active UI clients drop to `0`; add best-effort `lockAll()` in `OpenVaultMacApp.applicationWillTerminate`.
- **High-Impact UI & Platform Fixes**:
  - Decouple mutable `AccountInfo` fields (`lastSyncedAt`, `biometricEnabled`) from `SessionPhase` equality so sync completions stop incrementing `workspaceRenderID` and destroying the macOS 3-column workspace.
  - Fix the no-op Menu Bar "Unlock with Touch ID" button in `App/macOS/App/MacMenuBarPopoverView.swift` and drive Menu Bar TOTP with `TimelineView(.periodic(from: .now, by: 1))`.
  - Fix `settingsModel.shouldLock(for: .screenLock)` in `App/iOS/App/IOSCompositionRoot.swift` and add `changeCount`-tracked clipboard clearing on lock/sign-out in `App/iOS/App/IOSClipboard.swift`.
- **Script & Boundary Guard Fixes**:
  - Remove the undefined `$PROFILE` check breaking `./Scripts/export-macos.sh --install`.
  - Fix the potentially unbound `af_ent` variable in `Scripts/verify-security-boundaries.sh`.

### Track 0D — `OpenVaultSSHBridge` Critical Security Regressions
- Harden `App/macOS/SSHBridge/SSHBridgeListener.swift` and `Sources/VaultCore/SendAndSecurityOperations.swift`:
  - Restore cryptographic `session-bind@openssh.com` signature verification and forwarded-session rejection.
  - Reject ad-hoc code signatures (`SecCodeSignatureFlags.adhoc`) and require `anchor apple` / `anchor apple generic` when resolving peer identity.
  - Enforce `SSHUserAuthRequest` validation and reject RSA-SHA1 flags in `signSSHBridgeRequest`, restore `Data -> SecretBox -> SecureBytes.erase` private-key decryption, suppress `itemName` comments when locked, bound concurrent socket connections, and use non-blocking sockets with idle/I/O timeouts.

### Phase 0 Exit Gate
- Full `swift test` green, with dedicated regression tests covering every P0 item above.
- `./Scripts/verify-security-boundaries.sh` passes and `./Scripts/export-macos.sh --install` completes without errors.
- Manual macOS verification confirms `OpenVaultCore` PID terminates and stays terminated after both Lock and `Cmd+Q`.

---

## Phase 1 — `@CoreRPC` Swift Macro IPC & `SMAppService` Mach Agent Core

**Goal**: Replace ~3,100 LOC of custom distributed-actor + `OVXB` IPC with a compile-time Swift Macro contract, unify `VaultSSHWire`, and convert `OpenVaultCore` into an on-demand nested helper `.app` Mach Agent with dual `core-ui` / `core-ssh` endpoints.

### Step 1.1 — Implement `VaultCoreAPIMacros` & Binary Plist Transport *(parallel with 1.2)*
- Add build-time-only compiler plugin target `VaultCoreAPIMacros` (`swift-syntax` dependency strictly confined to build time; zero shipped runtime dependency) in `Package.swift`.
- Implement `@CoreRPC(name:, schemaVersion:)` and `@RPCMethod(idempotent:, cancellableBiometric:, rateLimit:, stagedInputLimit:)` generating:
  - Strong-typed `<Name>Request` / `<Name>Response` enums (`Codable & Sendable`).
  - `<Name>MethodDescriptor` compile-time metadata table + protocol `schemaDigest: UInt64`.
  - `<Name>XPCClient` (automatic biometric cancellation via `withTaskCancellationHandler`, single dying-PID retry on idempotent calls, single-pass read-only `FileHandle` streaming for `RPCInputStream`).
  - `<Name>XPCDispatcher<Impl>` (4 MiB pre-decode cap, compile-time `stagedInputLimit` enforcement, `.secretReveal` rate limiting, structured `VaultCoreError` transport).
- Implement `"OVRP"` fixed frame header + `PropertyListEncoder(outputFormat: .binary)` wire codec.
- Define separated `VaultCoreUIService` and `VaultCoreSSHService` protocols; delete `XPCDistributedActorSystem.swift`, `XPCBinaryCodec.swift`, and `VaultCoreDistributedActor.swift`; migrate and pass all L4 anonymous `NSXPCListener` contract tests.

### Step 1.2 — Extract Shared `VaultSSHWire` *(parallel with 1.1)*
- Move zero-key, zero-storage OpenSSH agent protocol framing, `verifySessionBind`, `SSHPeerIdentity.resolve`, and non-blocking `AsyncUnixSocket` into `VaultCoreAPI` (`VaultSSHWire`).
- Update both `OpenVaultSSHBridge` and `VaultCore` to share `VaultSSHWire`, deleting all duplicated socket/auth/frame logic from `SSHBridgeListener.swift`.

### Step 1.3 — Convert `OpenVaultCore` to Nested `OpenVaultCore.app` Mach Agent *(depends on 1.1 + 1.2)*
- **Packaging & Build Templating**:
  - Update `Config/project.yml` so `OpenVaultCore` builds as `type: application` (`CFBundlePackageType = APPL`, `LSBackgroundOnly = YES`), embedded under `OpenVault.app/Contents/Helpers/OpenVaultCore.app` with `Assets.car` (AppIcon) and the existing `dev.moooyo.openvault.core` provisioning profile.
  - Add pre-codesign `Scripts/render-launchagents.sh` to expand `${DEVELOPMENT_TEAM}` and `${OPENVAULT_BUNDLE_ID}` from `.plist.in` templates into `Contents/Library/LaunchAgents/`:
    - `dev.moooyo.openvault.core.plist`: `ProcessType = Interactive`, `RunAtLoad = false`, `KeepAlive = false`, dual `MachServices` (`...shared.core-ui` and `...shared.core-ssh`).
    - `dev.moooyo.openvault.ssh-bridge.plist`: `ProcessType = Background`, `RunAtLoad = true`, `KeepAlive = { SuccessfulExit: false }`, **zero `MachServices`**.
- **Entitlements & Boundary Guards**:
  - Add only `com.apple.security.temporary-exception.mach-lookup.global-name` (strictly `[ "$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ui" ]`) to `Config/Entitlements/OpenVault-macOS.entitlements`.
  - Extend `Scripts/verify-security-boundaries.sh` to validate rendered LaunchAgent plists (zero `$()` placeholders, exact Mach name alignment with `Info.plist`/entitlements), embedded provisioning profile in `OpenVaultCore.app`, and absence of `core-ssh` lookup permission on `OpenVault.app`.
- **Dual Listeners, Direct SSH Activation & Preflight**:
  - Replace `NSXPCListener.service()` in `App/macOS/CoreService/main.swift` with dual `NSXPCListener(machServiceName:)` instances (`core-ui` pinning host bundle ID + Team ID; `core-ssh` pinning `ssh-bridge` bundle ID + Team ID), releasing active PID slots on both `interruptionHandler` and `invalidationHandler`.
  - Delete Core -> Bridge reverse registration in `CoreServiceCompositionRoot.swift`; connect `OpenVaultSSHBridge` directly to `core-ssh` (on-demand `launchd` activation) and watch `<AppGroup>/ssh/` via `DispatchSource` to reconcile `identities.bin` and `~/.bitwarden-ssh-agent.sock`.
  - Enforce Core-owned `LAContext` Touch ID for all locked and unlocked SSH approvals (UI panel only selects duration); implement `openvault://ssh-approval/<requestID>` wakeup for master-password fallback; enforce `ephemeralSSHUnlock` re-lock + `_exit(0)` and unified exit check `canExit = !anyAccountUnlocked && activeUIConnections == 0 && activeSSHSignRequests == 0`.
  - Add `CoreAgentPreflight` to `OpenVault.app` startup (App Translocation / read-only volume check, `SMAppService.agent` registration, `.requiresApproval` recovery sheet + `SMAppService.openSystemSettingsLoginItems()`, and `schemaDigest` / `CFBundleVersion` upgrade refresh).

### Phase 1 Exit Gate
- Macro expansion tests + L4 XPC contract tests pass; built `.app`/`.appex` bundles verified free of `swift-syntax`.
- Physical macOS verification passes for: (1) Lock -> Core `_exit(0)`, (2) `Cmd+Q` & `kill -9 OpenVault` -> Core auto-locks & exits, (3) `ssh` with `OpenVault.app` quit -> direct Touch ID prompt -> signature -> Core exits, (4) System Settings Login Item disabled -> clean recovery UI.

---

## Phase 2 — Core FSM, SQLCipher FTS5, Incremental Sync & Homelab Networking

**Goal**: Break up the monolithic `VaultContainer`, deliver `< 5 ms` encrypted full-field FTS5 search, upgrade sync/outbox to incremental fail-closed semantics, and make self-hosted homelab networking first-class.

All three tracks below can execute **in parallel**:

### Track 2A — Per-Account FSM & Non-Cooperative Compute Pool
- Refactor `Sources/VaultCore/VaultContainer.swift` into a thin router (`VaultHub`) managing per-account `AccountSessionActor` instances with serialized transitions (`SignedOut -> Locked <-> Unlocking -> Unlocked -> Locking`) and monotonic `sessionEpoch` checks across every `await` boundary.
- Scope `autoFillAccessMode`, conditional passkey tickets, AutoFill leases, and SSH identity snapshot updates strictly per account (fixing `switchActiveAccount` and `signOut` cross-account leakage).
- Route Argon2id/PBKDF2 derivation, large Send/attachment streaming encryption, and bulk import parsing onto a dedicated non-cooperative worker pool.

### Track 2B — Production SQLCipher & Encrypted FTS5 Search
- Upgrade `Sources/VaultStorage/VaultDatabase.swift`:
  - Switch `sqlite3_key` to SQLCipher raw-key hex syntax (`x'<64-hex>'`), pin `PRAGMA cipher_compatibility = 4`, enforce `PRAGMA synchronous = FULL` + `PRAGMA secure_delete = ON`, and use `PRAGMA wal_checkpoint(TRUNCATE)` on clean teardown.
  - Introduce a single-writer + bounded WAL read-connection pool with per-connection prepared statement caching.
  - Wrap all multi-table mutations (cipher/folder + outbox + blind indexes + passkey receipts + FTS5) in single atomic transactions.
- Implement Schema Migration adding `cipher_search_meta` and `cipher_fts` (`tokenize = 'trigram case_sensitive 0 remove_diacritics 1'`):
  - Strictly enforce field allowlisting (index `name`, subtitle, normalized URI domain/path without query, folder, card metadata, non-sensitive identity fields, SSH fingerprint/comment, non-hidden custom fields, and `notes` **only when `reprompt == 0`**; never index passwords, TOTP seeds, full card numbers/CVVs, SSN/passport/license numbers, private keys, hidden fields, password history, or `reprompt != 0` notes/fields).
  - Maintain incrementally via `content_hash` inside sync/mutation transactions, with 250-item batched background backfill on initial upgrade.
  - Implement dual-path query execution (`>= 3`-char tokens via FTS5 BM25 + SQL filter JOIN; `1–2`-char tokens via `cipher_search_meta` on the WAL read pool) and preserve BM25 rank order in `VaultListViewModel` when `isSearchResult == true` (also fixing `unfiledOnly` and active filter changes during search).

### Track 2C — Incremental Sync, Dependency-Aware Outbox & Homelab Networking
- **Incremental Sync & Resilient SignalR**:
  - Upgrade `SignalRClient` and `RealtimePushCoordinator` with `/negotiate`, MessagePack + JSON fallback, 300 ms entity-ID debounced coalescing + `GET /api/ciphers/{id}` incremental fetches (collapsing large bursts to one full sync), active WebSocket ping + receive timeout, framing error propagation, bounded streams, explicit `URLSession.finishTasksAndInvalidate()`, and 401 circuit breaking.
  - Skip blind-index and FTS5 recomputation for unchanged ciphers during full sync; avoid serial full-vault PKCS#8 re-parsing in `publishAllIdentities`.
- **Outbox & Fail-Closed 3-Way Merge**:
  - Add offline outbox support for `trash`, `restore`, `archive`, `unarchive`, and attachments; block dependent cipher creates/updates when a parent offline folder create fails; preserve `base_payload_json` from `serverCipher` on superseded updates; include `folder_id` in outbox CAS `WHERE` clauses; guard queued `.delete` against remote edits.
  - Introduce explicit `merging` outbox state and fail-closed conflict handling for `remote.edit == false`, reverse lifecycle transitions (restore/unarchive), and collection updates (`PUT /api/ciphers/{id}/collections`).
  - Persist `ASCredentialIdentityPublisher` generation watermarks and route all identity updates through the single coordinator.
- **First-Class Self-Hosted Networking**:
  - Add per-account custom Root CA / SPKI pins (honoring explicit pins for self-signed certificates), mTLS PKCS#12 client certificates, custom HTTP headers (e.g., Cloudflare Access), and split-origin `notificationsURL` / `iconsURL` (fixing official Bitwarden Cloud).
  - Fix `AuthMiddleware` caller cancellation propagation, concurrent `installGrant` stale-token return, and non-silent rotated refresh-token persistence; stop serializing large JSON decoding on `BitwardenAPIClient`'s actor executor.
  - Change `WebsiteIconFetcher` to opt-in (`enabled = false` by default), expand SSRF filters (`.ts.net`, `.box`, `.fritz.box`, `*.nip.io`, `*.sslip.io`, `*.xip.io`), add negative caching + bounded concurrency, and restrict `ImageIO` decoding to PNG/JPEG/WebP.

### Phase 2 Exit Gate
- 20,000-item FTS5 benchmark passes (`< 5 ms` query latency) with security tests confirming zero leakage of secrets or `reprompt != 0` notes.
- Live Vaultwarden integration tests pass with self-signed CA, custom headers, SignalR incremental push, and concurrent offline conflict fault injection.

---

## Phase 3 — Anti-Rollback `.ovsnap v2`, Hardened Crypto & Bitwarden Protocol Parity

**Goal**: Harden AutoFill projections against rollback and jetsam, modernize `CArgon2` and key erasure, and achieve full Bitwarden protocol interoperability.

All three tracks below can execute **in parallel**:

### Track 3A — `.ovsnap v2`, Streaming `VaultReader` & Self-Healing Inbox
- Split `recentCipherIDs` into an independent sealed `recents.ovrec` file (`< 8 KiB`) so `recordUse` never rewrites full snapshots.
- Persist per-account `minGeneration` in shared Keychain (`AutoFillControlPlane`) and enforce `reader.generation == pointer.generation && reader.generation >= minGeneration` in `AutoFillSnapshotStore.openSnapshot`.
- Route all snapshot publishes (sync, SignalR, CRUD, `emptyTrash`, `importVault`, inbox drain) through one per-account single-flight debounced publisher streaming directly to the temp `fd`, with overflow-safe bounds checks and CoW-safe page-cache erasure.
- Ensure every `VaultReader` code path (search, empty-recents fallback, Text-to-Insert) streams via `forEachCipherPage` + bounded Top-K heap, add search debounce & biometric retry UI in `CredentialProviderViewController`, and remove dead macOS extension clipboard timers.
- Upgrade `AutoFillEventInbox` to deterministic per-`(cipherID, credentialID)` `signCount` coalescing (`sc-<hash>.ovevt`), single-flight crash-safe drain with password-save idempotency receipts, non-acknowledgement on transient errors, and multi-generation private-key retention in `AutoFillWriteOnlyBox` (never silently overwriting valid keys on transient Keychain errors).

### Track 3B — Multi-Threaded NEON `CArgon2` & Memory-Safety Hardening
- Upgrade `Sources/CArgon2/argon2.c` and `Package.swift` with `pthreads` lane parallelism, Apple Silicon NEON vectorization, `-O3` flags, and safe extension-side Argon2 memory caps.
- Fix immutable `CFData` CoW leaks in `RSACrypto.swift` and `CredentialKey.swift` by copying via `CFDataGetBytePtr` into controlled `SecretBox` storage; zero PKCS#7 padding slack in `SymmetricCrypto.aesCBC`; switch constant-time comparison to Darwin `timingsafe_bcmp`; fix `bindMemory`/`assumingMemoryBound` strict-aliasing UB and all `Unmanaged<CFError>` leaks; deduplicate `Base64URL` and ASN.1 DER codecs.

### Track 3C — Bitwarden Protocol Parity & Linear-Time URI/PSL Engine
- Introduce `CipherEnvelope` supporting legacy `EncryptionType` `0`, `1`, `5`, `6`, 32-byte `UserKey`, legacy type-0 attachments, and the abstraction seam for Bitwarden v2/v3 `COSE Encrypt0` (`7`); default modern RSA wrapping to OAEP-SHA256 (type `3`), support RFC 5958 PKCS#8 v1, and support cross-vault re-keying when moving items between personal and organization vaults.
- Fix Bitwarden Passkey wire interop: standard Base64 `userHandle`, `"RSASSA-PKCS1-v1_5"` RS256 `keyAlgorithm`, raw-byte canonicalized `credentialId` blind-index tokens, real WebAuthn `prf` (`hmac-secret`) evaluation, and expanded COSE/CBOR types.
- Decode and enforce `SyncResponse.domains` (`equivalentDomains`, `globalEquivalentDomains`) and `policies`, add `userDecryptionOptions` and Send v2 email-OTP models.
- Unify UTS #46 IDNA normalization across `Scripts/update-psl.py` and `PublicSuffixList.swift`, validate all `psl.bin` trie offsets at load time (fail-closed), separate supplemental multi-tenant heuristics from core PSL rules, canonicalize IPv4/IPv6 via `inet_ntop`, support colons in bare URI paths and `iosapp://`/`androidapp://` schemes, align `.host`/`.startsWith`/`.exact`/case-insensitive `.regex` rules, and replace `NSRegularExpression` + heuristic ReDoS checks with a linear-time Thompson NFA/DFA regex matcher.

### Phase 3 Exit Gate
- 20,000-item AutoFill extension benchmark confirms `< 25 MB` peak RAM; snapshot rollback, inbox crash, and key-rotation regression suites pass.
- Bitwarden/Vaultwarden golden interop vector suite passes (legacy + modern encryption types, bidirectional passkeys, equivalent domains, UTS #46 PSL, all `UriMatchType` variants, and ReDoS inputs).

---

## Phase 4 — 6-Module Convergence, Unified `VaultUI`, Packaging & 4-Gate CI

**Goal**: Consolidate the repository to minimal maintenance entropy, eliminate duplicated UI shells and missing daily-driver features, fix release distribution pipelines, and lock in real end-to-end verification.

### Step 4.1 — 18 -> 6 Module Convergence *(dedicated atomic PR for clean git bisect)*
- Consolidate SwiftPM targets into 6 libraries + 1 build-time macro plugin: `CArgon2`, `VaultPrimitives`, `VaultCoreAPI` (+ `VaultCoreAPIMacros`), `VaultAutoFillEngine`, `VaultCore`, and `VaultUI`.
- Strip POSIX filesystem I/O and `Bundle.main` reads from protocol/primitive models; delete duplicate enum/DTO adapters.
- Simplify `Config/project.yml` target dependency lists, unify deployment floors to **iOS 26.0 / macOS 26.0**, and update `Scripts/verify-security-boundaries.sh` to enforce the 6-module security graph.

### Step 4.2 — Unified `VaultUI`, Missing Features & Endpoint Privacy *(parallel with 4.3)*
- Delete duplicated `App/macOS/App/MacSettingsSceneView.swift` and `ItemDetailScreen+InPlaceEdit.swift`'s 34 `@State` form fields; converge macOS and iOS onto single canonical `SettingsScreen` + `ItemEditViewModel` (restoring editable custom fields, URI match types, reprompt toggle, timeout actions, and surfaced errors).
- Switch macOS main window to single-instance `Window` (or per-window navigation state) to prevent multi-window singleton corruption.
- Ship missing core UX: Master Password Reprompt dialog (including for trash/archive/delete), Multi-Account switcher & add-account flow, Attachment upload/download UI, macOS `SyncStatusScreen` navigation, iOS global touch/keyboard activity monitoring, and `MacSSHApprovalPanel` dwell animation ordering.
- Ship practical endpoint privacy: `SecureField` + `.autocorrectionDisabled()` on all secret inputs, macOS `NSWindow.sharingType = .none`, iOS `UIScreen.isCaptured` awareness, consistent username clipboard policy, and immediate cleanup of iOS Send staging files.
- Upgrade auxiliary engines: zxcvbn-grade dictionary/combinatorics in `VaultAudit` (unified with `PasswordGenerator` thresholds + fixed 8-vs-32 symbol entropy calculation), opt-in HIBP k-anonymity breach check, standalone missing-2FA & expiring-card audits, click-to-open findings; add Bitwarden account-encrypted JSON, KeePass `.kdbx`, Apple/FIDO2 CXF, ZIP64 `.1pux` with passkeys, and per-item warning isolation in `VaultTransfer`.

### Step 4.3 — Distribution Pipelines, 4-Gate CI & Documentation Refresh *(parallel with 4.2)*
- Upgrade `Scripts/export-macos.sh` to `xcodebuild archive` + `exportArchive` with `Developer ID Application` + Developer ID provisioning profiles and working `notarytool` notarization; add `.ipa` archive/export to `Scripts/build-ios.sh`.
- Establish all **4 CI Verification Gates**:
  1. Unit & property tests (including `VaultCoreAPIMacros` and newly added `VaultUI` tests).
  2. Bitwarden protocol interop golden vector suite.
  3. Real multi-process E2E covering actual macOS/iOS app shells, `OpenVaultCore.app` Mach Agent, `OpenVaultSSHBridge`, and `OpenVaultAutoFill.appex` (closing the fixture-only UI test blind spot).
  4. 20,000-item scale, `< 25 MB` AutoFill RAM, `< 5 ms` FTS5 latency, and crash/concurrency fault-injection gate.
- Rewrite `README.md`, `docs/ARCHITECTURE.md`, and design handoff docs to match the shipped v3 architecture with zero drift.

### Phase 4 Exit Gate
- Clean 6-module build graph on iOS 26.0 / macOS 26.0; one-command notarized macOS Developer ID build and iOS `.ipa` export.
- All 4 CI verification gates green.
