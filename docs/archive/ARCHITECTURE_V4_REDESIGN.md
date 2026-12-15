# OpenVault Architecture v4 Redesign Specification (Plan B — Unified App Store-Compliant Native Architecture)

Status: Historical v4 Design Record (superseded where simplified by [ARCHITECTURE.md](ARCHITECTURE.md) and [V5_SIMPLIFICATION.md](V5_SIMPLIFICATION.md))  
Date: 2026-12-14  
Supersedes: Architecture v3 (macOS 3-process XPC/LaunchAgent design, retired and removed in Phase 5)  
Decision: **Unified In-Process Core Across macOS & iOS, Zero-Exception App Store Compliance, In-Process Sandbox SSH Agent, Incremental AutoFill `.ovsnap v3` (Base + Delta), True Per-Account `VaultHub` / `AccountEngine`, and Audited Upstream Cryptography**

---

## 1. Context, First-Principles Audit Summary & Locked Decisions

Architecture v3 established strong security primitives—zero-SQLCipher AutoFill extensions, a `UserKey`-encrypted per-account search index, summary-first / JIT secret presentation, and automated security boundary verification. However, a full-repository first-principles audit of the ~116.5k LOC v3 codebase revealed that macOS 3-process isolation (`OpenVault.app` + `OpenVaultCore.app` + `OpenVaultSSHBridge`) and multi-projection sprawl introduced disproportionate complexity and real defects at subsystem seams:

1. **Disproportionate Cost of macOS Out-of-Process Isolation**:
   - Permanently blocks Mac App Store distribution (`SMAppService.agent` LaunchAgents plus `temporary-exception.mach-lookup.global-name` and `temporary-exception.files.home-relative-path.read-write`).
   - Imposes brittle Login Items approval UX and blocks running from DMG/App Translocation paths.
   - Directly caused real cross-process regressions: macOS `autoLockPolicy` silently failing to cap AutoFill lease TTL (UI writes `UserDefaults.standard` without App Group while Core reads App Group suite), `SSHWireSocketLifecycle` attempting `chmod($HOME, 0o700)` inside App Sandbox (`EPERM`), asymmetric 32 MiB encode / 4 MiB decode reverse-XPC caps on `publishCredentialIdentities`, cold-spawning Core on every `ssh-add -l`, ~1,280 LOC of manual RPC forwarding boilerplate, missing cancellation/timeouts on 60+ RPCs, and plaintext temp-file staging for uploads.
2. **Multi-Projection Consistency & Multi-Account Gaps**:
   - `LockFreeAutoFillLease` and `ConditionalPasskeyUpgradeTicket` are global single-slot records despite per-account snapshots and OS credential identities—breaking QuickType fill for non-active accounts and wiping secondary accounts on cold-launch full sync.
   - `performOSCredentialStoreProjectionPublish` invokes `publishIncrementalDiff(changedCipherIDs: [])` (silent no-op) while advancing the projection cursor; `AutoFillEventInbox` deterministic `sc-<hash>.ovevt` filenames suffer a read-then-unlink lost-update race; every single cipher edit triggers a full-vault `.ovsnap` rewrite; and un-drained AutoFill-created passkeys sit excluded from device backups indefinitely until the main app is opened.
3. **Storage, Concurrency & Memory-Zeroization Leaks**:
   - `VaultContainer` remains a monolithic actor (~39.5k LOC across extensions); `VaultDatabase` allocates a 3-connection WAL read pool that zero callers invoke; `VaultSearchIndexDatabase` runs multi-statement reads without `BEGIN DEFERRED` snapshot transactions and calls `DispatchSemaphore.wait()` inside an actor during close.
   - `syncSearchIndex` calls `keyring.decryptDetail()` on every cipher—decrypting every password, TOTP seed, CVV, SSN, and SSH/FIDO2 private key into unerasable Swift `String`s solely to build a non-secret search index.
   - Trigram FTS5 falls back to a partial `instr` scan for 1–2 character tokens, omitting notes, folders, URI paths, and custom fields for common 2-character CJK queries.
4. **Cryptography & Protocol Drift**:
   - Custom 1,022-line C99 `CArgon2` carries avoidable long-term audit liability; `KDF.extensionSafeMaximumMemoryKiB` is unused; WebAuthn PRF uses a proprietary HKDF label and omits SHA-256 pre-hashing required by WebAuthn L3 / CTAP2; `COSEEncrypt0` fails on `.a128GCM` and diverges from Bitwarden v2/v3 XChaCha20-Poly1305 / `COSE_Key`; legacy 32-byte `UserKey` edits emit non-interoperable Type 2 MACs.
5. **Unwired Core Capabilities**:
   - Homelab TLS/mTLS/Custom Root CA/Custom Headers/Split URLs are implemented in `HTTPTransport`/`ServerEnvironment` but hardcoded to `nil` in `VaultContainer`; `EquivalentDomainMatcher` is never passed in `VaultReader`; `externalizedContext` is dead 6-layer plumbing; Website Icons default to enabled despite being documented as opt-in.

### Locked Architectural Decisions (v4 / Plan B)

| Dimension | Locked Decision |
| :--- | :--- |
| **Platform Process Topology** | **100% isomorphic across macOS and iOS**: 2 products per platform — Main App (`OpenVault.app` running `VaultCore` in-process) + Zero-SQLCipher AutoFill Extension (`OpenVaultAutoFill.appex`). Delete `OpenVaultCore.app`, `OpenVaultSSHBridge`, `@CoreRPC` macro plugin, `"OVRP"` XPC wire stack, and all LaunchAgent templates. |
| **Distribution & Entitlements** | **2 Apple Developer App IDs total** (`dev.moooyo.openvault` and `dev.moooyo.openvault.autofill`). **Zero** `temporary-exception.*` entitlements. Fully compatible with local Development builds, Developer ID + Notarization, TestFlight, iOS App Store, and Mac App Store. |
| **macOS SSH Agent** | In-process `SSHAgentServer` inside `OpenVault.app`, binding a sandbox-native Unix socket at `~/Library/Containers/<bundleID>/Data/ssh/agent.sock` (well under Darwin's 104-byte `sun_path` limit). Kept alive across window closes via `MenuBarExtra` + optional MAS-compliant `SMAppService.mainApp` Login Item, with optional Security-Scoped Bookmark access to `~/.ssh/known_hosts`. |
| **Module Graph** | **5 Swift library products + 1 internal C target** (`CArgon2`, `VaultPrimitives`, `VaultCoreAPI`, `VaultAutoFillEngine`, `VaultCore`, `VaultUI`). Zero compiler macro plugins, zero `swift-syntax` dependency. |
| **Core Concurrency & Storage** | Thin lock-free router **`VaultHub`** dispatching to isolated per-account **`AccountEngine`** actors. Remove unused `VaultDatabase` WAL read pool; enforce `BEGIN DEFERRED` read-snapshot transactions and async non-blocking pool teardown; add zero-secret `decryptSearchDocument` and full-field CJK 1–2 char search. |
| **AutoFill v3** | **`.ovsnap v3` (Base Snapshot + Append-Only Encrypted Delta Segments)** + per-account `LockFreeAutoFillLease` & `ConditionalPasskeyUpgradeTicket` + DB-aggregated multi-account `ASCredentialIdentityStore` + unique-ID race-free `AutoFillEventInbox` + background drain (`MenuBarExtra` resident on macOS, `BGProcessingTask` + unsynced indicator on iOS). |
| **Cryptography & Protocol** | Vendor audited upstream **`phc-winner-argon2`** (or `libsodium`), wire `extensionSafeMaximumMemoryKiB`, align WebAuthn L3 PRF & Bitwarden v2/v3 COSE Type 7 (`XChaCha20-Poly1305` / `COSE_Key`), and enforce read-only / upgrade-only guards for legacy 32-byte keys. |
| **Capability & UI Convergence** | End-to-end Homelab TLS/mTLS/Header persistence & UI, unified Command Outbox for all mutations (trash/archive/collections/sends), opt-in Website Icons default, single SQLCipher `app_preference` policy store, and thin platform shells free of `VaultCore` imports. |

---

## 2. Target Topology & 5-Library Module Graph

### Runtime Process Topology

```text
  ┌─────────────────────────────────────────────────────────────────────┐
  │ OpenVault.app (macOS & iOS — 100% Isomorphic Host App)              │
  │  • Thin Platform Shell + Shared VaultUI (imports VaultCoreAPI only) │
  │  • In-Process VaultHub -> Per-Account AccountEngine Actors          │
  │  • Private SQLCipher Main DB (Device Keychain Key, Single Writer)   │
  │  • Per-Account Search DB (HKDF(UserKey), Trigram + CJK Index)       │
  │  • Host-Owned LAContext Touch ID / Face ID & Secure Enclave Unwrap  │
  │  • [macOS only] In-Process SSHAgentServer                           │
  │      └─ ~/Library/Containers/<bundleID>/Data/ssh/agent.sock         │
  │      └─ Resident in MenuBarExtra + optional SMAppService.mainApp    │
  └──────────────────────────┬────────────────────────▲─────────────────┘
                             │ Atomic base / delta    │ Unique-ID ECIES
                             │ publish + compaction   │ drain (fg + bg)
                             ▼                        │
  ┌──────────────────────────────────────┐  ┌─────────┴────────────────┐
  │ <AppGroup>/snapshots/<acctTag>/      │  │ <AppGroup>/inbox/        │
  │  ├─ manifest.json (+ Keychain minGen)│  │   <acctTag>/<uuid>.ovevt │
  │  ├─ base-<baseGen>.ovsnap            │  │ (P-256 ECIES write-only; │
  │  ├─ delta-<baseGen>-<seq>.ovdel      │  │  never overwritten by    │
  │  └─ recents.ovrec                    │  │  deterministic filename) │
  └──────────────────────────┬───────────┘  └─────────▲────────────────┘
                             │ O_RDONLY paged stream  │ Atomic write
                             ▼                        │
  ┌─────────────────────────────────────────────────────────────────────┐
  │ OpenVaultAutoFill.appex (macOS & iOS)                               │
  │  • Zero SQLCipher, Zero Network, Zero VaultCore (< 25 MB peak RAM)  │
  │  • Per-Account LockFreeAutoFillLease & ConditionalPasskeyTickets    │
  │  • Streaming VaultReader (Base + Delta merged view + Inbox overlay) │
  └─────────────────────────────────────────────────────────────────────┘
```

### Module Graph (Zero `swift-syntax`, Zero Macro Plugins)

```text
                       ┌───────────────────────┐
                       │        CArgon2        │  Audited upstream phc-winner-argon2
                       └───────────┬───────────┘
                                   ▼
                       ┌───────────────────────┐
                       │    VaultPrimitives    │  Pure Crypto, Fido2, Generators, Protocol
                       │ (zero I/O, no SQLite) │  CipherEnvelope, PSL, LinearRegex
                       └─────┬───────────┬─────┘
                             │           │
              ┌──────────────┘           └──────────────┐
              ▼                                         ▼
┌───────────────────────────┐             ┌───────────────────────────┐
│       VaultCoreAPI        │             │    VaultAutoFillEngine    │
│ VaultCoreServicing +      │             │ Keyring, SecurityBridge,  │
│ Redacted Boundary Models  │             │ .ovsnap v3, ECIES Inbox,  │
│ (thin, zero IPC/macros)   │             │ Streaming VaultReader     │
└─────┬───────────────┬─────┘             └─────────────┬─────────────┘
      │               │                                 │
      ▼               └────────────────┬────────────────┘
┌───────────────────────────┐          ▼
│          VaultUI          │  ┌───────────────────────────┐
│ DesignSystem, ViewModels, │  │         VaultCore         │
│ SharedUI, Localization    │  │ VaultHub, AccountEngine,  │
│ (zero privileged imports) │  │ SQLCipher, Search, Sync,  │
└───────────────────────────┘  │ Network, Transfer, SSH    │
                               └───────────────────────────┘
```

### Target & Entitlements Matrix (`Config/project.yml`)

| Target | Bundle ID | App Sandbox | Network | App Group | Keychain Groups | Temporary Exceptions |
| :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| **`OpenVault` (macOS)** | `$(OPENVAULT_BUNDLE_ID)` | Yes | `network.client` | `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | `.shared` + implicit private (`$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`) | **None** (`files.user-selected.read-write` + `files.bookmarks.app-scope` for optional `known_hosts` only) |
| **`OpenVaultAutoFill-macOS`** | `$(OPENVAULT_BUNDLE_ID).autofill` | Yes | **No** | `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | `.shared` | **None** (`autofill-credential-provider = true`) |
| **`OpenVault-iOS`** | `$(OPENVAULT_BUNDLE_ID)` | iOS | Default | `group.$(OPENVAULT_BUNDLE_ID)` | `.shared` + implicit private | **None** |
| **`OpenVaultAutoFill-iOS`** | `$(OPENVAULT_BUNDLE_ID).autofill` | iOS | **No** | `group.$(OPENVAULT_BUNDLE_ID)` | `.shared` | **None** (`autofill-credential-provider = true`) |

*Pre-release note*: Because OpenVault is unreleased, moving macOS `VaultCore` from `dev.moooyo.openvault.core` to `dev.moooyo.openvault` uses the host app's fresh sandbox container and private Keychain group with zero legacy migration code.

---

## 3. macOS In-Process SSH Agent Architecture

1. **Sandbox-Native Socket Path**:
   - Default socket: `~/Library/Containers/$(OPENVAULT_BUNDLE_ID)/Data/ssh/agent.sock`.
   - Path length is `61 + username.count` bytes (safely under Darwin's 104-byte `sockaddr_un.sun_path` ceiling even for long usernames, whereas App Group paths risk `ENAMETOOLONG` above ~25-char usernames).
   - `OpenVault.app` owns `Data/ssh/` and applies `0o700` cleanly inside its own container—permanently eliminating the `$HOME` `chmod` sandbox `EPERM` defect.
   - Settings provides copyable `~/.ssh/config` (`IdentityAgent "..."`) and an optional user-run shell snippet (`ln -sf ... ~/.bitwarden-ssh-agent.sock`) without granting OpenVault any `$HOME` exception.
2. **Lifecycle & Residency**:
   - Powered directly by `Sources/VaultCore/SSHAgent/SSHAgentServer.swift` (zero `OpenVaultSSHBridge`, zero `VaultSSHWire` duplication).
   - Closing the main window leaves `OpenVault.app` resident in `MenuBarExtra` so `SSHAgentServer` continues serving `REQUEST_IDENTITIES` and `SIGN_REQUEST`; optional auto-launch uses MAS-compliant `SMAppService.mainApp`.
   - When the vault is locked, `VaultKeyring` is zeroed while `SSHAgentServer` stays listening: `REQUEST_IDENTITIES` responds in `< 1 ms` from the SQLCipher public-key index with item names stripped.
3. **Unified In-Process Approval & Ephemeral Unlock**:
   - On `SIGN_REQUEST`, `SSHAgentServer` validates `getpeereid` / `LOCAL_PEERTOKEN` `SecCode` (rejecting ad-hoc signatures), verifies `session-bind@openssh.com` (rejecting forwarding and RSA-SHA1), and invokes an in-process `MacSSHApprovalPrompter`.
   - **Unlocked + cache hit**: signs immediately via single-item JIT `SecretBox` decryption.
   - **Unlocked + prompt required**: presents `MacSSHApprovalPanel` for duration (`Once` / `15m` / `Until Lock`) and evaluates a fresh `LAContext` (`touchIDAuthenticationAllowableReuseDuration = 0`).
   - **Locked + biometric enabled**: evaluates headless Touch ID directly in-process, performs an ephemeral unlock, signs, and immediately re-locks `VaultKeyring`—with zero reverse-XPC or URL-scheme hops.
   - **Locked + master-password fallback**: activates `MacSSHApprovalPanel` directly in-process to collect the master password, performs ephemeral unlock/sign, and re-locks.
4. **Compliant User `known_hosts` Support**:
   - Settings offers an optional `NSOpenPanel` picker to grant a read-only app-scoped Security-Scoped Bookmark (`com.apple.security.files.bookmarks.app-scope`) for `~/.ssh/known_hosts`, merged with `/etc/ssh/ssh_known_hosts` inside `SSHKnownHosts`.

---

## 4. Core Concurrency, Storage & Search Purification

### 4.1 `VaultHub` + Per-Account `AccountEngine` Actors

Replace the monolithic `VaultContainer` actor with:
- **`VaultHub`** (thin lock-free `Sendable` coordinator holding an `OSAllocatedUnfairLock`-guarded map of `[String: AccountEngine]` and shared infrastructure: `VaultDatabase`, `VaultKeyring`, `NonCooperativeWorkerPool`, `KeychainBridge`, `SessionTokenStore`).
- **`AccountEngine`** (one Swift `actor` per `accountID`): owns that account's `AccountSessionActor` FSM, `BitwardenAPIClient`, `SyncEngine`, `RealtimePushCoordinator`, `ProjectionCoordinator`, `VaultSearchIndexDatabase`, `WebsiteIconFetcher`, and `PerAccountDrainGate`.
- **Cancellation hygiene**: Add `withTaskCancellationHandler` to queued waiters in `AccountSessionActor.acquireSlot()` and `NonCooperativeWorkerPool.run()`, and serialize `switchActiveAccount` / `suspendForBackground` / `resumeFromBackground` through the relevant `AccountEngine` actors.

### 4.2 SQLCipher Storage & WAL Read Hygiene

- **Remove unused `VaultDatabase` WAL read pool**: Main DB operations already serialize cleanly on `VaultDatabase`'s actor handle; removing its unused 3-connection `VaultReadConnectionPool` eliminates 3 idle SQLCipher opens and ~6 MiB of wasted page cache.
- **Snapshot-consistent search reads**: Wrap `overviewStats`, `executeKeysetBrowseQuery`, and `executeFTS5TrigramSummarySearch` (`count(*)` + page query) inside `BEGIN DEFERRED ... COMMIT` on `VaultSearchIndexDatabase` read connections so counts and page rows always reflect a single WAL snapshot.
- **Non-blocking pool teardown**: Replace `DispatchSemaphore.wait()` in `VaultReadConnectionPool.suspendAndClose()` with an `async` continuation drain so Swift's cooperative thread pool is never blocked.
- **Unified policy truth**: Persist `autoLockPolicy` (alongside all other security policies) in SQLCipher `app_preference`, eliminating `UserDefaults` split-brain between UI and Core.

### 4.3 Zero-Secret Search Indexing & Full-Field CJK Support

- **New `VaultKeyring.decryptSearchDocument(accountID:record:)`**: Decrypts **only** allowlisted non-secret fields (`name`, `subtitle`/username/brand/card-last4, `uris`, `fields` where `type != .hidden`, and `notes` strictly when `reprompt == 0`). Passwords, TOTP seeds, CVVs, SSNs, passport/license numbers, hidden custom fields, and SSH/FIDO2 private keys are **never decrypted** during indexing.
- **Full-field 1–2 char & CJK search**:
  - Maintain a compact `search_blob` column (normalized concatenation of allowlisted `name`, `subtitle`, `uris`, `folder`, `fields`, `notes`) and optional CJK bigram token table (`cipher_cjk_tokens`) in `VaultSearchIndexDatabase`.
  - Queries with any 1–2 character token (including ubiquitous 2-character Chinese terms like `"银行"`, `"微信"`, `"社保"`) search all allowlisted fields—not just `name`/`subtitle`/`domains`—while preserving weighted field relevance ranking.
- **Track search index in `ProjectionTarget`**: Add `.searchIndex` to `ProjectionCursorStore` so search rebuilds recover deterministically across crashes alongside AutoFill projections.

---

## 5. AutoFill v3 — Incremental `.ovsnap v3`, True Multi-Account & Write-Back Closure

### 5.1 `.ovsnap v3` Base Snapshot + Append-Only Encrypted Delta Segments

Eliminates full-vault rewrite amplification on single-item edits, sync diffs, and passkey `signCount` drains while preserving zero-SQLCipher, zero-`flock`, anti-rollback, and `< 25 MB` peak RAM guarantees.

#### Directory Layout (`<AppGroup>/snapshots/<accountTag>/`)

```text
snapshots/<accountTag>/
  ├─ manifest.json                     # Atomic rename pointer (generation, baseGen, deltas[], recentsSeq)
  ├─ base-<baseGen>.ovsnap             # Immutable paged AES-256-GCM full snapshot (64 KiB pages)
  ├─ delta-<baseGen>-<seq>.ovdel       # Immutable small AES-256-GCM delta segment (upserts + tombstones)
  └─ recents.ovrec                     # Hot < 8 KiB recency sidecar (unchanged concept, bound to baseGen)
```

#### Binary Format & Cryptography

- **`base-<baseGen>.ovsnap`** (`magic = "OVSN"`, `version = 3`): Retains v2's 96-byte authenticated header, 32-byte CSPRNG `fileSalt`, `HKDF-SHA256(snapshotKey, fileSalt, "OpenVault.OVSnap.BaseKey.v3")`, Section 1 (Metadata, now including **`equivalentDomains`**!), Section 2 (Sorted Blind Index), Section 3 (Cipher Directory + ID-Hash Table), Section 4 (Page Table), and Section 5 (64 KiB AES-256-GCM Data Pages).
- **`delta-<baseGen>-<seq>.ovdel`** (`magic = "OVDL"`, `version = 3`):
  - **64-byte plaintext header**: `magic` (`"OVDL"`, 4B), `version` (`3`, 2B), `flags` (`0`, 2B), `baseGeneration` (`UInt64`, 8B), `generation` (`UInt64`, 8B — globally monotonic across both bases and deltas), `accountTag` (16B), `deltaSalt` (32B — total 72B header; let's keep explicit 72B fixed alignment: `4+2+2+8+8+16+32 = 72B`).
  - **Key**: `HKDF-SHA256(snapshotKey, deltaSalt, "OpenVault.OVSnap.DeltaKey.v3")`.
  - **AAD**: All 72 header bytes (binding `baseGeneration`, `generation`, `accountTag`, `deltaSalt`).
  - **Sealed Payload**: Compact binary-encoded `AutoFillDeltaSegment`:
    - `upsertedCiphers: [AutoFillSnapshotCipher]` (only changed/added active non-SSH items)
    - `tombstonedCipherIDs: [String]` (deleted, trashed, archived, or unshared items)
    - `upsertedBlindEntries: [AutoFillSnapshotBlindEntry]` (blind tokens strictly for `upsertedCiphers`)
    - `metadataPatch: AutoFillMetadataPatch?` (optional updated `organizations`, `idAliases`, `equivalentDomains`, `encPrivateKey`)
- **Manifest & Anti-Rollback Watermark**:
  - `manifest.json`: `{ version: 3, generation: G, baseGeneration: B, baseFilename, deltas: [{ generation, filename }], publishedAtEpochSeconds }`.
  - Keychain `SnapshotGenerationWatermarkStore` pins `minGeneration` against `manifest.generation` (monotonically incremented by **both** delta appends and base compactions).
  - On open, `AutoFillSnapshotReader` fails closed if:
    - `manifest.generation < watermark.minGeneration`
    - any listed delta is missing, truncated, has `delta.baseGeneration != manifest.baseGeneration`, or has non-strictly-increasing `delta.generation`
    - the final segment's `generation != manifest.generation` (or `base.generation != manifest.generation` when `deltas` is empty).

#### Reader Overlay Semantics (`VaultReader`)

Because delta chains are strictly bounded (see Compaction below), `AutoFillSnapshotReader` loads all active deltas into an in-memory overlay map (`overrideCiphers: [String: AutoFillSnapshotCipher]`, `tombstones: Set<String>`, `deltaBlindIndex: [ScopeToken: Set<String>]`) at open time (typically `< 256 KiB`), keeping the base `.ovsnap` strictly streamed with its 2-page `ErasableBuffer` cache:

- **Lookup by `cipherID`**: Check `tombstones` (return `nil`) -> check `overrideCiphers` -> fall back to base `idHashTable` + 64 KiB page read.
- **Discovery by blind token**: Union base binary-search matches with `deltaBlindIndex` matches, exclude `tombstones`, and for any base slot whose `cipherID` appears in `overrideCiphers`, substitute the delta cipher and re-verify its current blind tokens (so an edited URI immediately stops matching its old domain).
- **Streaming search / Text-to-Insert**: Emit `overrideCiphers.values` first, then stream base 64 KiB pages skipping any `cipherID` in `tombstones ∪ overrideCiphers.keys`.
- **Zero-lock concurrent safety**: Compaction writes `base-<G>.ovsnap` (`O_EXCL` + `fsync`), atomically swaps `manifest.json`, advances Keychain `minGeneration`, and retains the previous base + delta set for 1 generation before GC so in-flight readers never fail mid-read.

#### Compaction Triggers (When Delta -> New Base)

Core appends a delta for incremental mutations (`1...N` changed ciphers) and triggers full base compaction automatically whenever **any** threshold is exceeded:
- `deltas.count >= 16`
- Cumulative delta bytes `>= 512 KiB` or `>= 15%` of `base.byteLength`
- Tombstone + override count `>= 256` items
- Structural rebuild (initial unlock with no base, account key rotation, org key change, or full sync touching `> 20%` of the vault).

### 5.2 True Multi-Account Control Plane & OS Identity Store

- **Per-account `LockFreeAutoFillLease`**: Store `[accountID: AutoFillLeaseRecord]` in shared Data Protection Keychain (`LockFreeAutoFillLeaseStore`). On QuickType direct fill (`prepareInterfaceToProvideCredential`), decode `recordIdentifier` -> extract target `accountID` -> verify that specific account's lease -> unwrap that account's Secure Enclave key -> open that account's `.ovsnap v3`. In manual pickers, support switching across all leased accounts.
- **Per-account `ConditionalPasskeyUpgradeTicket`**: Key tickets by `(accountID, registrableDomain)` (capped at 4 recent active tickets with 180s TTL), and consume a ticket **only after** `AutoFillEventInbox.append` succeeds.
- **DB-aggregated `MultiAccountIdentityCoordinator`**:
  - On cold launch or any full sync, aggregate identities across **all** signed-in accounts persisted in SQLCipher (never calling `replaceAll` with only the first synced account).
  - Fix `performOSCredentialStoreProjectionPublish` to compute the real full-account identity diff/reconciliation instead of passing `changedCipherIDs: []`.
  - Use `*ReturningSuccess` OS store calls so transient failures or disabled AutoFill state leave `appliedRevision < requiredRevision` and automatically self-heal on next foreground/unlock.

### 5.3 Race-Free `AutoFillEventInbox` & Background Drain Closure

- **Unique event IDs for all event kinds**: Remove deterministic `sc-<hash>.ovevt` filenames. Every `.passkeySignCount` event uses a fresh UUID filename (`<uuid>.ovevt`). During `pendingSnapshot` and drain, coalesce `max(signCount)` per `(cipherID, credentialID)` and acknowledge strictly the exact `eventIDs` read—completely eliminating the concurrent read-then-unlink lost-update race.
- **Cache decrypted inbox snapshot per `VaultReader` unlock session** (invalidated on local append) to avoid repeated full-directory ECDH decryption across discovery and fill calls.
- **Close the un-synced passkey durability window**:
  - **macOS**: Resident `MenuBarExtra` host watches `<AppGroup>/inbox/` via `DispatchSource` and drains + syncs to Vaultwarden immediately when unlocked (or surfaces a subtle menu-bar badge when locked with pending AutoFill saves).
  - **iOS**: Register a `BGProcessingTask` (`dev.moooyo.openvault.inbox-sync`) scheduled whenever the app enters background, plus best-effort `ASCredentialIdentityStore` immediate registration for newly created passkeys inside the extension (matching confirmed password saves) and a clear in-app banner when un-synced AutoFill credentials await unlock.
- **Wire `EquivalentDomainMatcher`**: Persist account global/custom equivalent domains into `.ovsnap v3` metadata and pass `EquivalentDomainMatcher` at every `bestMatchingURI` call site in `VaultReader`.

---

## 6. Cryptography & Bitwarden/Vaultwarden Protocol Alignment

1. **Audited Upstream Argon2id**: Replace the custom C99 implementation in `Sources/CArgon2/argon2.c` with vendored `phc-winner-argon2` (pinned tag, compiled with pthreads + `-O3` + `memset_s` wipe) and enforce `KDF.extensionSafeMaximumMemoryKiB` (`64 MiB`) inside `VaultAutoFillEngine` so AutoFill extensions fail gracefully with a clear message instead of being killed by Jetsam on high-memory accounts.
2. **Standard WebAuthn L3 / CTAP2 PRF**: Fix `Fido2Authenticator.evaluatePRF` to compute `SHA-256("WebAuthn PRF\0" || salt)` before HMAC and align `credRandom` derivation with Bitwarden's canonical passkey PRF specification so PRF-derived secrets remain portable across official Bitwarden clients and devices.
3. **Bitwarden v2/v3 COSE Type 7**: Fix `.a128GCM` 16-byte key slicing in `COSEEncrypt0`, add `XChaCha20-Poly1305` (24-byte nonce), `COSE_Key` CBOR key unwrapping, and external AAD namespace binding for forward compatibility with Bitwarden crypto v2/v3.
4. **Legacy 32-Byte Key Safety**: Refuse to encrypt new/edited ciphers on `isLegacyUserKey` accounts until the user rotates their account encryption key (preventing non-interoperable Type 2 MAC writes), while passing `allowLegacyEnvelope: true` consistently across read paths for legacy accounts.
5. **Memory Hygiene Cleanup**: Erase `Data(plaintext.utf8)` in `COSEEncrypt0.encrypt`, erase `pkcs8Representation` after conditional passkey upgrade staging, wrap `DatabaseKeyProvider` output in `ErasableBuffer`, and remove the dead 6-layer `externalizedContext` parameter.

---

## 7. End-to-End Capability Wiring & Thin-Shell Consolidation

1. **Homelab Networking End-to-End**: Persist per-account `notificationsURL`, `iconsURL`, `pinnedSPKISHA256`, `customRootCADER`, `customHeaders`, and mTLS PKCS#12 references (storing mTLS passwords and sensitive header values in Core's private Keychain group) and expose them in Login advanced server settings and Account Settings.
2. **Unified Command Outbox**: Extend `OutboxStore` and `SyncEngine+Outbox` beyond cipher CRUD and folders to queue `trash`, `restore`, `archive`, `unarchive`, `updateCollections`, and Send mutations offline with dependency ordering and fail-closed conflict checks.
3. **Opt-In Website Icons**: Align `VaultContainer` and `SettingsViewModel` defaults to `showWebsiteIcons = false` so zero third-party icon requests occur unless explicitly enabled.
4. **Thin UI Shells**: Remove all direct `import VaultCore` statements from `App/iOS/App/*`; consolidate duplicated `CipherType` presentation helpers, folder alert coordinators, trash/archive subtitle formatters, 120ms search debounce modifiers, and generation-fenced import size guards into `VaultUI`.

---

## 8. Phased Implementation Plan & Verification Gates

```text
Phase 1: Plan B De-XPC & In-Process macOS Core + Sandbox SSH Agent (~8-10k LOC net deletion)
   │
   ▼
Phase 2: Crypto, Zero-Secret Search, CJK Indexing & SQLCipher Read Hygiene
   │
   ▼
Phase 3: AutoFill v3 (.ovsnap v3 Base+Delta, Multi-Account Leases, Unique-ID Inbox, BG Drain)
   │
   ▼
Phase 4: VaultHub + Per-Account AccountEngine & Unified Command Outbox
   │
   ▼
Phase 5: Homelab Wiring, Thin-Shell Consolidation & Documentation Truth Sync
```

### Phase Exit Gates

- **Phase 1 Gate**: `swift test` green (zero `swift-syntax` in `Package.resolved`); `./Scripts/verify-security-boundaries.sh --app ...` confirms zero `temporary-exception.*`, zero `Contents/Helpers/OpenVaultCore.app`, zero `Contents/Library/LaunchAgents/`, zero SQLCipher in AutoFill `.appex`; macOS local Development install + Developer ID archive + iOS Simulator/device builds succeed; in-process `SSHAgentServer` signs Ed25519/RSA requests over `Data/ssh/agent.sock` both unlocked and via ephemeral locked Touch ID.
- **Phase 2 Gate**: Unit & memory-boundary tests prove `syncSearchIndex` never invokes `decryptDetail` or touches secret fields; 2-char CJK queries match notes/folders/fields; upstream `phc-winner-argon2` passes RFC 9106 + Bitwarden golden vectors; WebAuthn PRF and COSE Type 7 interop vectors pass; zero dead WAL read pool connections on `VaultDatabase`.
- **Phase 3 Gate**: Benchmark confirms single-item edit publishes a `< 4 KiB` `.ovdel` without rewriting `base-*.ovsnap`; peak AutoFill RAM stays `< 25 MB` on a 20,000-item vault across base + 16 deltas; multi-account QuickType fill works for non-active accounts without cold-launch wipe; concurrent `signCount` drain stress test shows zero lost updates.
- **Phase 4 Gate**: Concurrency fault-injection tests confirm account A heavy sync/import never stalls account B unlock/search; offline trash/archive/collections/Send mutations replay cleanly on reconnect.
- **Phase 5 Gate**: Live Vaultwarden integration tests (`Scripts/test-integration.sh`) pass with custom CA / headers / mTLS; dual-platform UI regression (`Scripts/test-ui-regression.sh`) passes; `docs/ARCHITECTURE.md` and `README.md` match live code 1:1.
