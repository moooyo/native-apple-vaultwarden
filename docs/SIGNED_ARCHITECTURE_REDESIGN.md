# OpenVault Signed-Only Architecture Redesign

Status: Approved Design
Decision: **Single-Track Signed Architecture — Zero-SQLCipher AutoFill Snapshots, Unified ECIES Event Inbox, Full Mozilla PSL, and Independent `SMAppService` SSH Bridge**
Scope: `VaultCrypto`, `VaultProtocol`, `VaultKeyring`, `VaultStorage`, `VaultSecurityBridge`, `VaultReader`, `VaultSync`, `VaultCoreAPI`, `VaultCore`, `SSHAgentCore`, `App/macOS`, `App/iOS`, `App/AutoFill`, `Config/`, `Scripts/`

---

## 1. Context, Locked Decisions & Target Model

OpenVault's current architecture already enforces strong process separation on macOS (zero-privilege UI, redacted XPC data plane, Core-owned Touch ID) and O(1) blind-indexed AutoFill. However, five structural compromises remain:

1. **Dual-profile maintenance & fallback surface**: Supporting an unsigned `local` profile forces legacy Login Keychain bootstrap (`LocalDatabaseKeyLoader`), file-based token fallback (`EncryptedFileSessionTokenStore`), software biometric wrapping (`LocalBiometricKeyWrapping`), `disable-library-validation`, and `#if OPENVAULT_SIGNED_PROFILE` branches across the codebase.
2. **Shared mutable SQLCipher WAL in App Group**: AutoFill extensions open the live SQLCipher WAL database in the shared App Group container, requiring `-shm` shared memory access, complex iOS background `suspendAndClose`/`reopen` state machines to avoid `0xdead10cc`, shared exposure of the master DB passphrase, and linking `SQLCipher` inside memory-constrained AutoFill extensions.
3. **Fragmented AutoFill write-back protocols**: Five overlapping cross-process mechanisms (`PasskeyRegistrationHandoff`, `PasswordSaveHandoff`, `AutoFillCredentialUpdateQueue`, `ConditionalPasskeyUpgradeTicketStore`, `AutoFillWriteOnlyBox`) duplicate directory management, quarantine, size checks, and envelope framing across ~5,100 LOC in `VaultSecurityBridge`.
4. **Partial hand-maintained Public Suffix List**: `BlindIndex.swift` maintains a static `Set<String>` lacking full Mozilla PSL coverage (including self-hosted DDNS/tunneling domains like `synology.me`, `ts.net`, `devtunnels.ms`), wildcard (`*`) / exception (`!`) rules, and IDNA Punycode normalization.
5. **App-bound SSH Agent lifecycle**: Because `OpenVaultCore.xpc` is an `Application`-scoped XPC service, quitting `OpenVault.app` kills the SSH agent socket, and keeping locked-vault SSH listening alive forces cold-respawning a privileged Core process (holding network, private Keychain, and DB access) solely to listen on a Unix socket.

### Locked Constraints

- **Signed-only distribution**: All macOS and iOS builds use a valid Apple Developer Team ID. macOS targets direct / Developer ID / local signed installation (Mac App Store restrictions do not apply). The unsigned `local` profile is removed completely.
- **No legacy data migration**: OpenVault is pre-release; existing local databases do not require automatic migration to the new private storage paths.
- **Zero Apple Developer Portal changes**: Reuse the existing 3 App IDs (`dev.moooyo.openvault`, `.core`, `.autofill`), existing App Groups, and existing Keychain Access Group without adding new Portal entries or provisioning profiles.

### Target Architecture: One Core, Many Immutable Projections

```
                     ┌──────────────────────────────────────┐
                     │        OpenVault.app (macOS)         │
                     │ Zero network / Keychain / App Group  │
                     └──────────────────┬───────────────────┘
                                        │ Code-signed XPC (redacted DTOs)
                                        ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │        OpenVaultCore.xpc (macOS) / OpenVault-iOS Host App (iOS)         │
 │  Sole owner of private SQLCipher DB, private DB key, OAuth tokens,      │
 │  network, sync, Secure Enclave Touch/Face ID, and VaultKeyring          │
 └───────────┬──────────────────────────┬─────────────────────────▲────────┘
             │ Atomic publish           │ Atomic publish          │ Drain & unlink
             ▼                          ▼                         │
 ┌───────────────────────┐  ┌─────────────────────────┐  ┌────────┴───────────────┐
 │ snapshots/<acctHash>/ │  │ ssh/identities.bin      │  │ inbox/<acctTag>/*.ovevt│
 │  └─ snap-<gen>.ovsnap │  │ (public keys only)      │  │ (P-256 ECIES sealed)   │
 └───────────┬───────────┘  └───────────┬─────────────┘  └────────▲───────────────┘
             │ O_RDONLY, zero lock      │ O_RDONLY, zero lock     │ Append-only
             ▼                          ▼                         │
 ┌───────────────────────┐  ┌─────────────────────────┐           │
 │ OpenVaultAutoFill     │  │ OpenVaultSSHBridge      │           │
 │ Zero SQLCipher        │  │ SMAppService LaunchAgent│           │
 │ Zero network          │  │ Zero Keychain / network │           │
 │ Reads .ovsnap via     │  │ Serves ssh-add -l       │           │
 │ UserKey-derived key   │──┼─► On SIGN_REQUEST: wakes│───────────┘
 └───────────────────────┘  │   Core + UI for Touch ID│ (AutoFill writes inbox)
                            └─────────────────────────┘
```

---

## 2. Target Process & Entitlements Matrix (Zero Portal Changes)

| Target | Bundle ID | Network | App Group | Keychain Groups | SQLCipher | Notes |
|---|---|---|---|---|---|---|
| `OpenVault` (macOS UI) | `$(BUNDLE_ID)` | No | **None** | **None** | **No** | Only `app-sandbox` + `files.user-selected.read-write` |
| `OpenVaultCore.xpc` (macOS) | `$(BUNDLE_ID).core` | Yes | `$(TeamID)$(BUNDLE_ID).shared` | `.shared` + implicit private | Yes (private dir) | Exits cleanly on lock; never respawned for SSH |
| `OpenVault-iOS` (iOS) | `$(BUNDLE_ID)` | Yes | `group.$(BUNDLE_ID)` | `.shared` + implicit private | Yes (private dir) | Private DB eliminates App Group WAL locks |
| `OpenVaultAutoFill` (macOS/iOS) | `$(BUNDLE_ID).autofill` | **No** | Shared App Group | `.shared` only | **Removed** | Reads `.ovsnap`, appends `.ovevt` |
| `OpenVaultSSHBridge` (macOS) | `$(BUNDLE_ID).ssh-bridge` | **No** | `$(TeamID)$(BUNDLE_ID).shared` | **None** | **No** | `SMAppService` LaunchAgent; holds `/.bitwarden-ssh-agent.sock` exception |

**Keychain Ownership Split**
- **Process-private Keychain** (`$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)` — Core on macOS, Host App on iOS):
  - 32-byte SQLCipher database passphrase (never shared with AutoFill).
  - OAuth `refresh_token` and `remembered_device` tokens (`SessionTokenStore`).
- **Shared Data Protection Keychain** (`$(AppIdentifierPrefix)$(BUNDLE_ID).shared` — Core/Host App + AutoFill):
  - Secure Enclave `.biometryCurrentSet` biometric `UserKey` envelope.
  - `AutoFillWriteOnlyBox` P-256 public key (plaintext) + `UserKey`-sealed P-256 private key.
  - `AutoFillControlPlane` records: active AutoFill session lease and short-lived conditional passkey upgrade ticket.

---

## 3. Phase 1 — Single-Track Signed Convergence

Remove every unsigned fallback path so the entire codebase assumes Data Protection Keychain, App Groups, and code-signed IPC unconditionally.

### Deletions
- **Build specs & entitlements**:
  - Delete `Config/profile.local.yml`, `Config/Entitlements/OpenVault-macOS-local.entitlements`, `Config/Entitlements/OpenVaultCore-xpc-local.entitlements`, and `Config/Entitlements/Libraries.coderequirement`.
  - Merge `Config/project.base.yml` + `Config/profile.signed.yml` into a single `Config/project.yml`.
- **Fallback code**:
  - Delete `App/macOS/App/LocalDatabaseKeyLoader.swift`.
  - Delete `LocalMacLoginKeychainStore` and `DatabaseKeyProvider.Storage.macLogin` from `VaultSecurityBridge`.
  - Delete `EncryptedFileSessionTokenStore` from `Sources/VaultSecurityBridge/SessionTokenStore.swift`.
  - Delete `Sources/VaultSecurityBridge/LocalBiometricKeyWrapping.swift` and `biometric_envelope` from fresh V1 `account_session` DDL in `SchemaMigrations.swift`.
  - Delete `bootstrapWithPassphrase` from `MacXPCTransportContract`, `XPCVaultCoreClient`, and `App/macOS/CoreService/main.swift`.
  - Delete `CoreRuntimeProfile` and all `#if OPENVAULT_SIGNED_PROFILE` branches across `App/`, `VaultCore`, `VaultCoreAPI`, and `VaultSharedUI`.
- **Scripts**:
  - Simplify `Scripts/export-macos.sh` and `Scripts/build-ios.sh` by removing `--profile local` and ad-hoc / self-signed branches.
  - Enforce `newConnection.setCodeSigningRequirement(...)` unconditionally in `CoreServiceDelegate`.

---

## 4. Phase 2 — Full Mozilla Public Suffix List (PSL) & IDN Normalization

Replace the partial hand-maintained `multiLabelPublicSuffixes` set in `Sources/VaultCrypto/BlindIndex.swift` with a build-time compiled full Mozilla Public Suffix List (both `ICANN` and `PRIVATE` sections).

### Design
1. **Offline compiler & pinned data (`Scripts/update-psl.py`)**:
   - Compiles Mozilla's `public_suffix_list.dat` into a compact, deterministic binary resource (`Sources/VaultCrypto/Resources/psl.bin`, target < 100 KB) using a reversed-label prefix trie (or sorted UTF-8 label table with flags for `exact`, `wildcard` (`*`), and `exception` (`!`)).
   - Records upstream commit/date metadata in a sidecar comment/header for auditable updates; zero runtime network access.
2. **Evaluation algorithm (`Sources/VaultCrypto/PublicSuffixList.swift`)**:
   - Full RFC/PSL semantics: split normalized hostname into labels right-to-left, collect matching exact, wildcard (`*.suffix`), and exception (`!label.suffix`) rules; exception rules take precedence over wildcard/exact rules and strip one label; longest matching rule wins; implicit default rule is `*`.
   - Exact public suffixes (e.g., `github.io`, `synology.me`, `s3.us-east-1.amazonaws.com`) never collapse to their parent domain.
3. **IDNA / Punycode normalization**:
   - Normalize internationalized domain names to lowercase ASCII Punycode (`xn--...`) before PSL matching and blind-index hashing so Unicode and ASCII representations of the same host produce identical tokens across `BlindIndex.normalizeDomain`, `normalizeRPID`, and `VaultAudit`.
4. **Verification**:
   - Comprehensive unit tests covering standard PSL test vectors, wildcard/exception rules (`*.ck`, `!www.ck`, `*.kawasaki.jp`, `!city.kawasaki.jp`), self-hosted/DDNS/tunneling hosts (`synology.me`, `myqnapcloud.com`, `asuscomm.com`, `ts.net`, `devtunnels.ms`, `nip.io`, `sslip.io`), AWS regional suffixes, and IDN inputs.

---

## 5. Phase 3 — Unified `AutoFillEventInbox` & `AutoFillControlPlane`

Collapse the three App Group handoff queues (`PasskeyRegistrationHandoff`, `PasswordSaveHandoff`, `AutoFillCredentialUpdateQueue`) into a single lock-free, ECIES-encrypted append-only inbox, and unify the two Keychain control stores on one monotonic-fencing primitive.

### 5.1 Unified `AutoFillEventInbox`

- **Single directory**: `<AppGroup>/inbox/<accountTag>/` (where `accountTag` is truncated SHA-256 of `accountID`), plus `<AppGroup>/inbox/<accountTag>/.quarantine/` for self-healing corrupt envelopes.
- **Single file format**: `<uuid>.ovevt`, written atomically (`O_CREAT | O_EXCL` temp file + `fsync` + `rename`), max 32 KiB per event, zero `flock`.
- **Single cryptographic protocol**: Every event — whether written from a background non-UI callback (`SupportsConditionalPasskeyRegistration`, `SupportsCredentialUpdate`, `.generatedPasswordFilled`) or an interactive biometric-unlocked AutoFill sheet — is sealed with `AutoFillWriteOnlyBox` (ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM).
  - AAD binds `(formatVersion, accountTag, eventKind, eventID, keyID)`.
  - Opening requires decrypting the `UserKey`-sealed P-256 private key via `VaultKeyring`, so both the unlocked host Core and an interactively biometric-unlocked `VaultReader` can read pending events seamlessly.
- **Typed event payload (`AutoFillInboxEvent`)**:
  - `.passkeyRegistered(StagedPasskeyRegistration)` — interactive or conditional WebAuthn registration; merged live by `VaultReader` into discovery, assertion, and `excludeCredentials` checks until drained.
  - `.passkeySignCount(cipherID: String, credentialID: Data, signCount: UInt32, updatedAt: Date)` — monotonic counter advancement; `VaultReader` merges `max(snapshotCount, inboxCount)` immediately.
  - `.passwordSaved(StagedPasswordSave)` — supports `.draft` and `.confirmed` states; draining deduplicates by `sessionID` so a `.confirmed` event supersedes any earlier `.draft`.
  - `.credentialUpdated(AutoFillCredentialUpdateEvent)` — relying-party updates (passkey username rename, unknown passkey, accepted passkeys list, unused password).
- **Idempotent Core drain loop**:
  1. List and decrypt valid `.ovevt` files for `accountID` (quarantining malformed/oversized/tampered files).
  2. Apply all decoded events to private SQLCipher inside a single `VaultMutationCoordinator` transaction (with existing `passkey_import_receipt` deduplication for passkeys).
  3. Publish a fresh `.ovsnap` snapshot reflecting the committed state.
  4. Unlink drained `.ovevt` files only after the snapshot pointer swap succeeds.

### 5.2 Unified `AutoFillControlPlane`

Extract a shared `MonotonicSessionFence` value type (`accountID`, `sessionID`, `bootSessionID` via `kern.bootsessionuuid`, `issuedAtMonotonic`, `expiresAtMonotonic` via `CLOCK_MONOTONIC_RAW`) used by both:
- `LockFreeAutoFillLease` (active session / independent biometric authorization)
- `ConditionalPasskeyUpgradeTicketStore` (180 s single-use passkey upgrade ticket)

Both live in shared Data Protection Keychain with zero file locks.

---

## 6. Phase 4 — Zero-SQLCipher Immutable AutoFill Snapshot (`.ovsnap`) & Private Core DB

### 6.1 Private SQLCipher Relocation

- **macOS (`OpenVaultCore.xpc`)**: Move `openvault.sqlite` from `<AppGroup>/` to `OpenVaultCore.xpc`'s private Application Support directory. Move the 32-byte database passphrase from `.shared` Keychain to `OpenVaultCore.xpc`'s process-private Keychain (`$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`).
- **iOS (`OpenVault-iOS`)**: Move `openvault.sqlite` from `<AppGroup>/` to the app's private Application Support directory (with `NSFileProtectionCompleteUntilFirstUserAuthentication`), and move the 32-byte passphrase to `OpenVault-iOS`'s process-private Keychain.
- **iOS background lifecycle simplification**: Because the live WAL database no longer resides in the shared App Group container, the main app no longer risks cross-process App Group file-lock `0xdead10cc` termination from SQLite handles; `IOSCompositionRoot` can simplify background suspension to a clean passive WAL checkpoint and retain privacy-shield + monotonic auto-lock enforcement.

### 6.2 Snapshot Encryption Key Derivation

- Derive a dedicated 32-byte snapshot key directly from `UserKey` inside `VaultKeyring`:
  `snapshotKey = HKDF-SHA256(ikm: UserKey.combined64, info: "OpenVault.AutoFillSnapshot.v1", L: 32)`
- Zero extra Keychain entries are required. Before biometric verification unwraps `UserKey`, the `.ovsnap` file on disk reveals no item counts, domains, organization keys, or blind-index structure.

### 6.3 `.ovsnap` Paged Binary File Format (v1)

All multi-byte integers are little-endian. Every encrypted block uses AES-256-GCM (12-byte random nonce + ciphertext + 16-byte tag) with length-prefixed AAD binding `(magic, version, accountTag, generation, sectionID, pageIndex)`.

1. **Unencrypted Fixed Header (48 bytes)**:
   - `magic: [UInt8; 4]` = `"OVSN"`
   - `version: UInt16` = `1`
   - `flags: UInt16` = `0`
   - `generation: UInt64` (strictly monotonic per account)
   - `accountTag: [UInt8; 16]` (first 16 bytes of `SHA256(accountID)`)
   - `metadataOffset: UInt32`, `metadataLength: UInt32`
   - `indexOffset: UInt32`, `indexLength: UInt32`
   - `directoryOffset: UInt32`, `directoryLength: UInt32`
2. **Metadata Section (1 AES-GCM block, `sectionID = 1`)**:
   - `accountID`, `encPrivateKey` (optional), enabled `[OrganizationKeyRecord(id, encOrgKey)]`, ordered `recentCipherIDs: [String]` (capped at 100), `publishedAt: Int64`.
3. **Sorted Blind-Index Section (1 AES-GCM block, `sectionID = 2`)**:
   - Flat packed array of 21-byte entries: `(scope: UInt8, tokenHash: [UInt8; 16], cipherSlot: UInt32)`, sorted lexicographically by `(scope, tokenHash, cipherSlot)`.
   - Scopes match `BlindIndexScope`: `.domain`, `.etldPlusOne`, `.regexURI`, `.rpID`, `.credentialID`.
   - `VaultReader` performs zero-allocation binary search directly over `UnsafeRawBufferPointer` / `RawSpan` in O(log N) time (~210 KB for 10,000 index entries).
4. **Cipher Directory Section (1 AES-GCM block, `sectionID = 3`)**:
   - Fixed-stride array indexed by `cipherSlot`: `(pageIndex: UInt32, offsetInPage: UInt32, byteLength: UInt32, cipherType: UInt8, flags: UInt8)` plus sorted `(cipherIDHash16 -> cipherSlot)` table for O(log N) direct lookup by `cipherID` (used by direct AutoFill fill & Text-to-Insert selection).
   - Flags encode `reprompt != 0`, `viewPassword`, and `hasTOTP`.
5. **Cipher Data Pages (`sectionID = 4`, `pageIndex = 0..<P`)**:
   - Each page packs up to **64 KiB** of active, AutoFill/Text-Insert-eligible cipher records (Logins, Cards, Identities, Secure Notes; **strictly excluding trashed, archived, and SSH key items**) and is encrypted as an independent AES-GCM block.
   - Each record carries only the fields `VaultReader` needs (`id`, `type`, `organizationID`, `reprompt`, `viewPassword`, `revisionDate`, `encName`, `encNotes`, `encBlob`, `encCipherKey`).
   - **Memory profile**: Direct credential fill decrypts **only 1 data page (≤ 64 KiB)**. Manual picker search and iOS Text-to-Insert stream pages sequentially, keeping peak extension memory far below the 120 MB ceiling even for 10,000+ item vaults.

### 6.4 Atomic Zero-Lock Publishing & Lifecycle

- **Directory layout**: `<AppGroup>/snapshots/<accountTag>/`
  - `snap-<generation>.ovsnap`
  - `current` (tiny JSON/binary pointer containing `{generation, filename}`, atomically replaced via `temp + fsync + rename`).
- **Publish triggers** (coalesced per account inside `VaultContainer`):
  - After `SyncEngine` commits a non-empty sync batch.
  - After local cipher create/patch/trash/restore/archive/delete/import.
  - After `recordUse` updates recent ranks (debounced).
  - After `drainAutoFillInbox` commits events.
  - On unlock if `current` is missing or stale.
- **Reader opening**: Read `current` pointer -> `open(O_RDONLY)` -> read header + decrypt metadata/index/directory + on-demand page reads -> close fd immediately. Zero POSIX locks; POSIX unlinked-inode semantics keep in-flight reads valid if a newer snapshot replaces `current` mid-operation.
- **Retention & teardown**:
  - Keep current generation + 1 previous generation to protect in-flight readers; unlink older snapshots after pointer swap.
  - On **sign-out** or **disabling AutoFill**: unlink `<AppGroup>/snapshots/<accountTag>/` completely.
  - On **lock**: retain the encrypted `.ovsnap` when `autoFillAccessMode == .independentBiometric` (it is ciphertext-only under `UserKey`); delete or revoke lease per mode (`LockFreeAutoFillLease` remains enforced on every unlock and operation).

### 6.5 Dependency Graph & Security Guard Enforcement

- Introduce `AutoFillSnapshotStore` protocol (`AutoFillSnapshotReading` / `AutoFillSnapshotPublishing`) in `VaultSecurityBridge` (or a dedicated zero-SQLCipher L1 module `VaultAutoFillSnapshot`).
- Remove `VaultStorage` and `SQLCipher` dependencies from:
  - `VaultReader` target in `Package.swift`
  - `AutoFillExtensionBase` in `Config/project.yml`
  - Embedded `SQLCipher.framework` in `OpenVaultAutoFill-macOS`
- Add static & live-bundle checks to `Scripts/verify-security-boundaries.sh`:
  - Assert `VaultReader` and AutoFill targets never depend on `VaultStorage` or `SQLCipher`.
  - Assert built `OpenVaultAutoFill.appex` bundles do not embed or link `SQLCipher.framework`.

---

## 7. Phase 5 — Independent `SMAppService` SSH Bridge (`OpenVaultSSHBridge`)

Decouple the OpenSSH Unix-domain socket listener from `OpenVaultCore.xpc` so SSH stays reachable even when `OpenVault.app` is closed and `OpenVaultCore.xpc` exits completely on lock.

### 7.1 Component Split

1. **`OpenVaultSSHBridge` (macOS `SMAppService.agent` LaunchAgent)**:
   - Embedded inside `OpenVault.app/Contents/Library/LaunchAgents/` + executable in `Contents/MacOS/OpenVaultSSHBridge`.
   - Entitlements: `com.apple.security.app-sandbox`, `com.apple.security.application-groups` (`$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared`), and `com.apple.security.temporary-exception.files.home-relative-path.read-write` (`/.bitwarden-ssh-agent.sock`). **Zero network, zero Keychain, zero SQLCipher.**
   - Managed via `SMAppService.agent(plistName:)` toggled from Settings ("Enable SSH Agent").
   - Supports `launchd` **Socket Activation** (`Sockets` dictionary in LaunchAgent plist): `launchd` owns the listening socket descriptor at a short stable path (well under the 103-byte `sockaddr_un.sun_path` limit) and optionally maintains the `~/.bitwarden-ssh-agent.sock` compatibility symlink; Bridge starts on first SSH client connection and can idle-exit cleanly.
2. **Public Identity Snapshot (`<AppGroup>/ssh/identities.bin`)**:
   - Atomically published by `OpenVaultCore.xpc` whenever SSH ciphers change, sync completes, active account switches, or SSH Agent is toggled.
   - Contains strictly non-secret metadata: `(accountID, cipherID, itemName, publicKeyBlob, keyFingerprint, approvalPolicy)`.
   - `REQUEST_IDENTITIES` (`ssh-add -l`) is answered directly by `OpenVaultSSHBridge` in < 1 ms without touching Core, SQLCipher, or UI.
3. **Peer Authentication & `known_hosts` Binding**:
   - `OpenVaultSSHBridge` retains all existing `SSHAgentCore` protocol hardening: `LOCAL_PEERTOKEN` (`audit_token_t`) peer code-signing resolution, `session-bind@openssh.com` verification against `~/.ssh/known_hosts`, rejection of forwarded sessions, and bounded connection/packet/IO timeouts.
4. **On-Demand Signing & Host Wakeup (`SIGN_REQUEST`)**:
   - Bridge checks its in-memory `SSHApprovalCache` (automatically invalidated whenever Core bumps a lock-generation counter in the App Group or revokes via Mach callback).
   - If the vault is unlocked and an approval cache hit exists, Bridge sends a minimal signing request `(accountID, cipherID, payload, peerIdentity, hostBinding)` over a code-signing-verified Mach XPC service (`$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).ssh-signer`) to `OpenVaultCore.xpc`, which performs single-item JIT decryption and `SecretBox` erasure.
   - If approval or unlock is needed (including when `OpenVault.app` is not running):
     1. Bridge wakes `OpenVault.app` via `NSWorkspace` (background-only / approval-sheet launch mode when not already open) and relays the approval request.
     2. `OpenVault.app` presents `MacSSHApprovalPanel`; user clicks approve → `OpenVaultCore.xpc` runs Option A Touch ID (unlocking if locked) → signs JIT → returns signature to Bridge.
     3. If the launch was strictly for a locked-vault SSH sign request, Core re-locks and exits immediately after signing (or follows the user's configured SSH approval policy).
5. **Core Lock Cleanup**:
   - Remove `sshAgentShouldStayListening` cold-start respawn logic from `XPCVaultCoreClient` and `OpenVaultCore.xpc`.
   - Remove `com.apple.security.temporary-exception.files.home-relative-path.read-write` from `OpenVaultCore-xpc.entitlements`.
   - Locking the final unlocked account now **always** terminates `OpenVaultCore.xpc` permanently until the user unlocks again or initiates a `SIGN_REQUEST`.

---

## 8. Wave 2 Roadmap

Kept strictly independent from Wave 1 so each track lands cleanly with minimal blast radius:
1. **Swift `distributed actor` + compact binary XPC transport** *(Implemented)*: Replaced the 50-case JSON `XPCRequestEnvelope` / `XPCResponseEnvelope` / `XPCRequestDispatcher` layer with `XPCDistributedActorSystem`, `VaultCoreDistributedActor`, and the bounded `"OVXB"` v1 `XPCBinaryCodec` (`XPCWireCodec`) while preserving out-of-band `FileHandle` staging (C-2/M-14), biometric cancellation, structured `VaultCoreError` propagation, and lock-exit memory reclamation.
2. **Swift 6.2 `Span` / `InlineArray` / `Mutex` deepening** *(Implemented)*: Migrated `ErasableBuffer` onto `Synchronization.Mutex`, added `Span`/`MutableSpan`/`RawSpan` APIs across `SecureBytes`/`SecretBox`/`SymmetricCryptoKey`, eliminated `iv + ciphertext` heap copies via streaming HMAC and stack `InlineArray` IV/MAC/Base64 lookup tables in `SymmetricCrypto`/`EncString`/`Base64URL`/`BlindIndex`/`PublicSuffixList`, and enabled lock-generation-fenced concurrent chunked `VaultKeyring.decryptSummaries`.
3. **Field-level 3-way sync merge** *(Implemented)*: Captures encrypted common-ancestor snapshots in `outbox.base_payload_json` (preserved across offline `update + update` coalescing) and automatically resolves non-overlapping offline cipher edits in `CipherThreeWayMerger` + `SyncEngine` (across scalars, URIs, passkeys with monotonic WebAuthn `counter` resolution, custom fields, and deduplicated password history) via lock-free crypto + atomic CAS (`applyMergedCipherOutbox`), while parking true same-field conflicts, trash/archive transitions, and locked-vault conflicts safely as `.updateConflict`.

---

## 9. Phased Rollout & Verification Matrix

| Phase | Deliverables | Verification Gate |
|---|---|---|
| **Phase 1** | Remove `local` profile, Login Keychain/file/soft-bio fallbacks, merge `Config/project.yml`, unconditional XPC code-signing requirement | `swift test` (all targets); `verify-security-boundaries.sh`; signed macOS & iOS simulator/device builds |
| **Phase 2** | `Scripts/update-psl.py`, compiled `psl.bin`, `PublicSuffixList.swift` (`ICANN`+`PRIVATE`, `*`/`!`, IDNA Punycode) wired into `BlindIndex` | `VaultCryptoTests` PSL vector & self-hosted DDNS suite; `VaultReaderTests` & `VaultSyncTests` |
| **Phase 3** | Unified `AutoFillEventInbox` (ECIES `.ovevt`) + `AutoFillControlPlane` (`MonotonicSessionFence`); delete 3 old handoff queues | `VaultSecurityBridgeTests`, `VaultReaderTests`, `VaultCoreTests`; quarantine & idempotent drain tests |
| **Phase 4** | Private SQLCipher DB + private DB key; `.ovsnap` paged binary writer/reader; remove `VaultStorage`/`SQLCipher` from `VaultReader` & AutoFill targets; simplify `IOSCompositionRoot`; update `verify-security-boundaries.sh` | Full `swift test`; `verify-security-boundaries.sh --app OpenVault.app` confirming zero `SQLCipher` in AutoFill; 10k-item snapshot benchmark & memory check |
| **Phase 5** | `OpenVaultSSHBridge` `SMAppService` LaunchAgent with Socket Activation, `identities.bin`, Mach XPC signing relay, wake-on-sign flow; remove Core cold-start SSH respawn & home-dir entitlement | `SSHAgentCoreTests` + macOS XPC contract tests; physical Mac verification: `ssh-add -l` and `ssh` with `OpenVault.app` locked and quit |
