# OpenVault Architecture v3 Redesign Specification

Status: Approved Target Design  
Date: 2026-12-13  
Execution Plan: [ARCHITECTURE_V3_PLAN.md](ARCHITECTURE_V3_PLAN.md)  
Decision: **Minimal-Necessary-Complexity Native Architecture — `SMAppService` Mach Agent Core, Compile-Time `@CoreRPC` Swift Macro IPC, SQLCipher FTS5 Encrypted Search, Anti-Rollback `.ovsnap v2`, and 6-Module Convergence**

---

## 1. Context, First-Principles Audit Summary & Locked Decisions

OpenVault's existing implementation already validates several high-leverage foundations for a self-hosted Bitwarden/Vaultwarden client on Apple platforms:

- **One Core, Many Immutable Projections**: Isolating mutable SQLCipher WAL storage inside the Core process while serving AutoFill via immutable encrypted snapshots and an append-only ECIES inbox eliminates `0xdead10cc` cross-process lock crashes and removes SQLCipher from memory-constrained extensions.
- **Independent Native Protocol Stack**: Implementing the Bitwarden protocol directly in Swift 6.2 without an embedded foreign SDK enables tight integration with CryptoKit, Secure Enclave, AuthenticationServices, and macOS process isolation.
- **Zero-Privilege macOS UI & Automated Boundary Guards**: Keeping `OpenVault.app` free of App Groups, Keychain access, and network entitlements—enforced statically and on signed bundles by `Scripts/verify-security-boundaries.sh`—provides strong static isolation.

However, a full-repository first-principles audit uncovered systemic friction at subsystem seams: fragile 3-hop SSH wakeup wiring and security regressions in `OpenVaultSSHBridge`, ~3,100 LOC of custom distributed-actor + binary-codec IPC with an O(N²) CoW bug, exclusive-mutex serialization defeating concurrent decryption, non-atomic sync/outbox/3-way-merge data-loss races, missing iOS `isExcludedFromBackup`, AutoFill extension full-vault RAM materialization (`allActiveCiphers()`), 18 fragmented SwiftPM targets, and duplicated macOS/iOS UI shells with unverified runtime seams.

### Locked Architectural Decisions

| Dimension | Locked Decision |
|---|---|
| **macOS Core Process Model** | `SMAppService` on-demand **Mach Agent** packaged as a nested `LSBackgroundOnly` helper bundle (`OpenVaultCore.app`), exposing dual isolated Mach endpoints (`core-ui` and `core-ssh`). Zero Apple Developer Portal changes (reuses existing 3 App IDs and provisioning profiles). |
| **SSH Agent Topology** | Zero-privilege `OpenVaultSSHBridge` LaunchAgent reuses shared `VaultSSHWire` (identical `session-bind` signature verification, `audit_token_t` peer auth with ad-hoc rejection, non-blocking Unix socket) and connects directly to `core-ssh` for on-demand Core activation. Headless Touch ID signing runs without waking `OpenVault.app`; master-password fallback wakes UI via `openvault://ssh-approval/<requestID>`. |
| **IPC Layer** | **Compile-time Swift Macro (`@CoreRPC` / `@RPCMethod`)** in a build-time-only `VaultCoreAPIMacros` plugin target + Apple native binary Property List (`PropertyListEncoder(outputFormat: .binary)`) + single-pass read-only `FileHandle` streaming. Replaces `XPCDistributedActorSystem` and custom `XPCBinaryCodec` completely. |
| **Full-Field Search** | **SQLCipher-internal encrypted FTS5** (`trigram` tokenizer + `cipher_search_meta` incremental hash & 1–2 char short-query fallback), strictly excluding secret fields and `reprompt != 0` notes, preserving BM25 relevance ranking through the UI. |
| **AutoFill Projections & Write-Back** | **`.ovsnap v2`** (split `recents.ovrec`, Keychain `minGeneration` anti-rollback watermark, single-flight debounced streaming publisher) + strictly streaming `VaultReader` (`< 25 MB` peak RAM) + stable-key coalesced `signCount`, crash-safe password save receipts, and multi-generation `AutoFillWriteOnlyBox` keys in `AutoFillEventInbox`. |
| **Core Concurrency & Crypto** | Per-account finite-state-machine `AccountSessionActor` (`sessionEpoch` fencing) + dedicated non-cooperative KDF/bulk worker pool + multi-threaded NEON `CArgon2` + lock-free stack-copy `VaultKeyring` + `CipherEnvelope` supporting `EncryptionType 0..7`. |
| **Module Graph & Platform Baseline** | Consolidate 18 SwiftPM targets into **6 security-boundary-aligned modules** (plus the build-time macro plugin). Unify deployment baseline at **iOS 26.0 / macOS 26.0** on Swift 6.2. |
| **Rollout Cadence** | **P0 triage first** (eliminate active security, data-loss, and crash bugs on the existing layout), then converge IPC, Mach Agent, FTS5, and the 6-module graph cleanly in gated phases. |

---

## 2. Target Topology & 6-Module Dependency Graph

### Runtime Process Topology

```text
  ┌─────────────────────────────────────────┐       ┌──────────────────────────────────┐
  │ OpenVault.app (macOS)                   │       │ OpenVault-iOS                    │
  │ Zero App Group / Zero Keychain / Zero   │       │ Shared VaultUI + In-Process Core │
  │ Network; mach-lookup core-ui only       │       └─────────────────┬────────────────┘
  └────────────────────┬────────────────────┘                         │ Direct Swift call
                       │ Mach XPC (core-ui)                           │
                       │ @CoreRPC + Binary Plist                      │
                       ▼                                              ▼
  ┌────────────────────────────────────────────────────────────────────────────────────┐
  │ OpenVaultCore.app (macOS SMAppService Mach Agent, LSBackgroundOnly) / iOS Host     │
  │  • Listener A: <TeamID>.<BundleID>.shared.core-ui  (host BundleID + TeamID)        │
  │  • Listener B: <TeamID>.<BundleID>.shared.core-ssh (ssh-bridge BundleID + TeamID)  │
  │  • Per-account AccountSessionActor FSM + non-cooperative KDF/bulk worker pool      │
  │  • Private SQLCipher (raw key, WAL read pool, FTS5, isExcludedFromBackup)          │
  │  • Core-owned LAContext Touch ID / Secure Enclave + Coalesced Projection Publisher │
  └───────────────┬───────────────────────────────┬────────────────────────────▲───────┘
                  │ Atomic streaming publish      │ Atomic publish             │ Single-tx
                  ▼                               ▼                            │ drain
  ┌─────────────────────────────────┐  ┌──────────────────────────────┐  ┌─────┴───────────────┐
  │ snapshots/<acctTag>/            │  │ ssh/identities.bin           │  │ inbox/<acctTag>/    │
  │  ├─ snap-<gen>.ovsnap           │  │ (public keys + compat flag;  │  │  ├─ *.ovevt (ECIES) │
  │  ├─ recents.ovrec               │  │  no item names while locked) │  │  └─ sc-<hash>.ovevt │
  │  └─ current (+ Keychain minGen) │  └──────────────┬───────────────┘  └─────▲───────────────┘
  └───────────────┬─────────────────┘                 │ O_RDONLY +             │ Append /
                  │ O_RDONLY paged stream             │ DispatchSource         │ coalesce
                  ▼                                   ▼                        │
  ┌─────────────────────────────────┐  ┌──────────────────────────────┐        │
  │ OpenVaultAutoFill.appex         │  │ OpenVaultSSHBridge           │        │
  │ Zero SQLCipher / Zero Network   │  │ SMAppService LaunchAgent     │        │
  │ VaultAutoFillEngine (<25 MB)    │──┼─ Zero Keychain / Zero Net    │────────┘
  └─────────────────────────────────┘  │ Connects directly to core-ssh│
                                       │ (launchd on-demand Core wake)│
                                       └──────────────────────────────┘
```

### 6-Module Convergence (Down from 18 Targets)

Modules are split **exclusively** where a compile-time or process-level security boundary requires isolation:

1. **`CArgon2`** *(C target)*: RFC 9106 Argon2id with `pthreads` lane parallelism, Apple Silicon NEON vectorization, and `-O3` optimization flags across Debug and Release builds.
2. **`VaultPrimitives`** *(L0 pure Swift — zero POSIX filesystem I/O, zero `Bundle.main`)*:
   - Cryptography (`CipherEnvelope` for `EncryptionType 0..7`, `SecretBox`, `VaultKeyring` primitives, `BlindIndex`, UTS #46 `PublicSuffixList`, linear-time NFA/DFA URI regex matcher).
   - FIDO2 / WebAuthn Level 3 (`VaultFido2`, reusing shared ASN.1 DER and secure-erase primitives).
   - Generators (`PasswordGenerator`, `PassphraseGenerator`, `UsernameGenerator`, `ApplePasswordRules`, `TOTP` + `HOTP`).
   - Canonical Bitwarden/Vaultwarden wire DTOs (single-pass case-insensitive decoding without redundant key-folding allocations).
3. **`VaultCoreAPI`** + **`VaultCoreAPIMacros`** *(IPC boundary contract)*:
   - `VaultCoreAPIMacros` is a build-time-only Swift compiler plugin (`swift-syntax` never enters any shipped binary).
   - Redacted boundary models (`CipherDetailView`, `CipherEditDraft`, `CipherPatch`, `LockResult`, `CorePolicySnapshot`).
   - `@CoreRPC` protocol definitions (`VaultCoreUIService`, `VaultCoreSSHService`) and generated request/response/client/dispatcher/codec code.
   - `VaultSSHWire`: zero-key, zero-storage OpenSSH agent protocol framing, `session-bind@openssh.com` cryptographic signature verification, `audit_token_t` peer code-signing resolution (strictly rejecting ad-hoc signatures), and non-blocking `AsyncUnixSocket`.
4. **`VaultAutoFillEngine`** *(AutoFill least-privilege L1 — zero SQLCipher, zero networking)*:
   - Consolidates `VaultSecurityBridge` and `VaultReader`.
   - Shared Data Protection Keychain backend, Secure Enclave biometric envelope, `AutoFillControlPlane` (`MonotonicSessionFence`), `.ovsnap v2` paged streaming reader/writer, `AutoFillWriteOnlyBox`, and `AutoFillEventInbox`.
5. **`VaultCore`** *(Privileged L2 core engine)*:
   - Internal sub-directories (not separate SwiftPM libraries): `Session` (per-account FSM actors), `Keyring`, `Storage` (SQLCipher + WAL pool + FTS5), `Network` (homelab TLS/mTLS/headers + SignalR), `Sync` (incremental sync, outbox, fail-closed 3-way merge, durable `ASCredentialIdentityPublisher`), `SSHSigner`, `Audit`, and `Transfer`.
6. **`VaultUI`** *(L3 presentation — zero privileged imports)*:
   - Consolidates `VaultDesignSystem`, `VaultViewModels`, and `VaultSharedUI`.
   - Single canonical implementation of Settings, Item Detail/Edit, Reprompt modal, Multi-Account switcher, Attachments, and Sync Conflict resolution shared across thin macOS and iOS shells.

---

## 3. macOS Process Model & `SMAppService` Mach Agent Core

### 3.1 Nested Helper App Bundle Packaging (`OpenVaultCore.app`)

Packaging `OpenVaultCore` as a bare Mach-O CLI binary inside `Contents/MacOS/` fails macOS AMFI enforcement for `keychain-access-groups` / Data Protection Keychain because bare executables cannot embed a provisioning profile, and `coreauthd` Touch ID prompts lose proper app branding. `OpenVaultCore` is therefore packaged as a background-only helper `.app` bundle:

```text
OpenVault.app/Contents/
├── MacOS/
│   ├── OpenVault
│   └── OpenVaultSSHBridge
├── Helpers/
│   └── OpenVaultCore.app/               # CFBundlePackageType = APPL, LSBackgroundOnly = YES
│       └── Contents/
│           ├── Info.plist               # CFBundleIdentifier = $(OPENVAULT_BUNDLE_ID).core
│           ├── embedded.provisionprofile # Reuses existing dev.moooyo.openvault.core profile
│           ├── MacOS/OpenVaultCore
│           └── Resources/Assets.car     # OpenVault AppIcon for system Touch ID sheet
├── Library/
│   └── LaunchAgents/
│       ├── dev.moooyo.openvault.core.plist        # Rendered at build time
│       └── dev.moooyo.openvault.ssh-bridge.plist  # Rendered at build time
└── PlugIns/
    └── OpenVaultAutoFill.appex
```

### 3.2 Dual Mach Endpoints, Sandbox Rules & Entitlements Matrix

Under macOS App Sandbox, a sandboxed process automatically receives `mach-register` and `mach-lookup` permission for Mach service names prefixed with its own App Group ID (`<TeamID>.<BundleID>.shared.*`).

- **UI Endpoint**: `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ui`
- **SSH Endpoint**: `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ssh`

| Target | Sandbox | Network | App Group | Keychain Groups | Additional Sandbox Exceptions |
|---|---|---|---|---|---|
| `OpenVault.app` | Yes | **No** | **None** | **None** | `files.user-selected.read-write` + `temporary-exception.mach-lookup.global-name: ["$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared.core-ui"]` |
| `OpenVaultCore.app` | Yes | Yes | `.shared` | `.shared` + implicit private | **None** (native `mach-register` via `.shared` prefix) |
| `OpenVaultSSHBridge` | Yes | **No** | `.shared` | **None** | `home-relative-path.read-write: ["/.bitwarden-ssh-agent.sock"]` (native `mach-lookup` for `core-ssh` via `.shared` prefix) |
| `OpenVaultAutoFill.appex` | Yes | **No** | `.shared` | `.shared` | None (zero Core IPC) |

Key security properties:
- `OpenVault.app` cannot access any App Group filesystem container, cannot access Keychain, cannot open network sockets, and is blocked at the kernel sandbox layer from looking up `core-ssh`.
- Neither `temporary-exception.mach-lookup.global-name` nor the nested `OpenVaultCore.app` helper adds any Apple Developer Portal App ID, App Group, or provisioning profile.
- **Build-time LaunchAgent plist rendering**: A pre-codesign build script (`Scripts/render-launchagents.sh`) expands `${DEVELOPMENT_TEAM}` and `${OPENVAULT_BUNDLE_ID}` from `.plist.in` templates into `Contents/Library/LaunchAgents/`. `Scripts/verify-security-boundaries.sh` verifies zero unexpanded `$()` tokens and exact string parity across LaunchAgent plists, `Info.plist`, and entitlements.

### 3.3 LaunchAgent Specifications

**`dev.moooyo.openvault.core.plist` (On-Demand Core)**:
- `BundleProgram`: `Contents/Helpers/OpenVaultCore.app/Contents/MacOS/OpenVaultCore`
- `AssociatedBundleIdentifiers`: `["${OPENVAULT_BUNDLE_ID}"]`
- `ProcessType`: `Interactive` (avoids efficiency-core / I/O throttling during Argon2id, batch decryption, and Touch ID)
- `RunAtLoad`: `false`, `KeepAlive`: `false`
- `MachServices`: both `...shared.core-ui` and `...shared.core-ssh` set to `true`

**`dev.moooyo.openvault.ssh-bridge.plist` (Lightweight Socket Listener)**:
- `BundleProgram`: `Contents/MacOS/OpenVaultSSHBridge`
- `AssociatedBundleIdentifiers`: `["${OPENVAULT_BUNDLE_ID}"]`
- `ProcessType`: `Background`, `RunAtLoad`: `true`, `KeepAlive`: `{ SuccessfulExit: false }`
- **Zero `MachServices`** (communication is strictly Bridge -> Core `core-ssh`; reverse Core -> Bridge registration is deleted).
- Watches `<AppGroup>/ssh/` via `DispatchSource.makeFileSystemObjectSource` to automatically reconcile `identities.bin` and the `~/.bitwarden-ssh-agent.sock` compatibility symlink whenever Core updates `useBitwardenCompatPath`.

### 3.4 Listener Isolation, Lifecycle & SSH Signing Flows

1. **Dual `NSXPCListener` Role Separation**:
   - Listener A (`core-ui`): enforces `effectiveUserIdentifier == geteuid()`, `setCodeSigningRequirement` pinning `OpenVault.app`'s exact bundle ID + Team ID, and single active UI PID (releasing the PID slot on both `interruptionHandler` and `invalidationHandler`). Exports `VaultCoreUIService` only.
   - Listener B (`core-ssh`): enforces `effectiveUserIdentifier == geteuid()`, `setCodeSigningRequirement` pinning `OpenVaultSSHBridge`'s exact bundle ID + Team ID, and single active Bridge PID. Exports `VaultCoreSSHService` (`signSSHRequest`, `cancelSSHRequest`) only.
2. **Deterministic Exit & Physical Memory Reclamation**:
   - Single exit invariant in Core: `canExit = !anyAccountUnlocked && activeUIConnections == 0 && activeSSHSignRequests == 0`.
   - **Normal Lock**: `lockAll()` returns an atomic `LockResult` carrying post-lock `accounts`, `activeAccountID`, `policySnapshot`, and `sshAgentStatus`. `OpenVault.app` immediately invalidates its `core-ui` connection and transitions to `.locked` without issuing any follow-up RPCs (fixing the lock-time respawn bug). Core closes SQLCipher and calls `Darwin._exit(0)`.
   - **App Quit (`Cmd+Q`) or Crash**: `applicationWillTerminate` performs best-effort `lockAll()`. Regardless, whenever `core-ui` `invalidationHandler` drops `activeUIConnections` to `0`, Core unconditionally locks `VaultKeyring`, revokes `LockFreeAutoFillLease`, clears conditional tickets and SSH approval caches, increments `identities.bin` `lockEpoch`, checkpoints/closes SQLCipher, and exits once any in-flight SSH sign completes.
3. **Direct SSH Signing & Core-Owned Hardware Presence**:
   - `OpenVaultSSHBridge` handles `REQUEST_IDENTITIES` locally from `identities.bin` in `< 1 ms` (stripping item names/comments whenever locked or `lockEpoch` indicates locked state).
   - On `SIGN_REQUEST`, Bridge cryptographically verifies `session-bind@openssh.com` and resolves peer identity via `VaultSSHWire` (rejecting ad-hoc signatures and forwarded sessions), then calls `core-ssh` directly—causing `launchd` to spawn `OpenVaultCore.app` on demand if not running.
   - Core re-validates `SSHUserAuthRequest`, rejects RSA-SHA1 flags, serializes prompts FIFO with a server-side timeout, decrypts private keys strictly into erasable `SecretBox` bytes, and enforces approval:
     - **Unlocked + valid approval cache hit** (bound to verified `peerIdentityKey`, `hostKeyFingerprint`, `cipherID`, `lockEpoch`): signs immediately.
     - **Touch ID required (locked or unlocked, whether or not `OpenVault.app` is running)**: Core invokes `coreauthd` Touch ID directly with peer identity, host fingerprint, and key name in `LAContext.localizedReason`. Even when `OpenVault.app` shows `MacSSHApprovalPanel` for duration selection (`Once` / `15m` / `Until Lock`), Core—never UI—evaluates Touch ID.
     - **Master-password fallback (biometrics disabled or user selects "Use Master Password")**: Core signals `OpenVault.app` via the active `core-ui` callback or `openvault://ssh-approval/<requestID>` URL launch; UI connects to `core-ui`, fetches the pending prompt by ID, and submits the master password to Core.
     - **Ephemeral unlock cleanup**: If Core unlocked solely for a locked-vault `SIGN_REQUEST` (`ephemeralSSHUnlock == true`), it re-locks and calls `Darwin._exit(0)` immediately after returning the signature.
4. **`CoreAgentPreflight` Startup State Machine (`OpenVault.app`)**:
   - Detects App Translocation / read-only DMG mounts and guides moving to `/Applications`.
   - Registers `SMAppService.agent(plistName: "dev.moooyo.openvault.core.plist")` when `.notRegistered`.
   - Surfaces `.requiresApproval` immediately with a direct `SMAppService.openSystemSettingsLoginItems()` action and automatic foreground retry.
   - Verifies `schemaDigest` + `CFBundleVersion` on initial handshake and refreshes stale Agent registrations cleanly across app upgrades.

---

## 4. Compile-Time `@CoreRPC` Swift Macro IPC Layer

### 4.1 Motivation & Deletions

The existing `XPCDistributedActorSystem` + `XPCBinaryCodec` (`OVXB`) stack costs ~3,100 LOC, duplicates ~45 signatures three times, double-encodes/double-decodes every invocation, relies on runtime Swift mangled symbol demangling for security limits, smuggles `FileHandle` / `biometricRequestID` via `@TaskLocal`, and suffers from an O(N²) CoW copy bug in `BinaryNode`.

All of `XPCDistributedActorSystem.swift`, `XPCBinaryCodec.swift`, and `VaultCoreDistributedActor.swift` are deleted and replaced by `@CoreRPC` + Apple's native binary Property List codec.

### 4.2 Macro Contract & Attributes

```swift
@CoreRPC(name: "CoreUI", schemaVersion: 1)
public protocol VaultCoreUIService: Sendable {
    @RPCMethod(idempotent: true)
    func vaultSnapshot(accountID: String) async throws -> VaultSnapshot

    @RPCMethod(cancellableBiometric: true)
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo

    @RPCMethod(rateLimit: .secretReveal)
    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String

    @RPCMethod(stagedInputLimit: 100 * 1024 * 1024)
    func importVault(
        accountID: String,
        format: TransferImportFormat,
        payloadStream: RPCInputStream,
        password: String?
    ) async throws -> TransferImportSummary

    func lockAll() async -> LockResult
}

@CoreRPC(name: "CoreSSH", schemaVersion: 1)
public protocol VaultCoreSSHService: Sendable {
    func signSSHRequest(_ request: SSHBridgeSignRequest) async -> SSHBridgeSignResponse
    func cancelSSHRequest(requestID: UUID) async
}
```

### 4.3 Generated Artifacts & Wire Framing

For each `@CoreRPC` protocol, `VaultCoreAPIMacros` generates:
1. **`<Name>Request` & `<Name>Response` enums** (`Codable & Sendable`), with structured `VaultCoreError` transport.
2. **`<Name>MethodDescriptor` compile-time table**: stable `UInt16` opcode, `isIdempotent`, `isCancellableBiometric`, `stagedInputLimit`, `rateLimitClass`, and a compile-time `schemaDigest: UInt64` computed from the protocol signature.
3. **`<Name>XPCClient`**: conforms to the protocol automatically; wraps `cancellableBiometric` methods with an explicit `authRequestID: UUID` header and `withTaskCancellationHandler` calling out-of-band `cancelBiometricAuth`; performs single dying-PID retry strictly for `idempotent` methods; streams `RPCInputStream` parameters over a single read-only `FileHandle` / POSIX pipe without duplicating plaintext temp files on disk.
4. **`<Name>XPCDispatcher<Impl>`**: single-pass decode, compile-time `stagedInputLimit` enforcement, rate-limit accounting for `.secretReveal`, and structured error mapping.
5. **Compact Wire Envelope**: 12-byte fixed header (`magic = "OVRP"`, `schemaVersion: UInt16`, `schemaDigest: UInt64` — or 16-byte aligned header) + `PropertyListEncoder(outputFormat: .binary)` payload, strictly bounded to `4 MiB` before decoding.

---

## 5. Core Concurrency, Cryptography & Bitwarden Protocol Interoperability

### 5.1 Per-Account FSM & Non-Cooperative Compute Pool

- Split the monolithic `VaultContainer` into a thin router (`VaultHub`) owning a map of isolated per-account **`AccountSessionActor`** instances.
- Each `AccountSessionActor` enforces strictly serialized state transitions (`SignedOut -> Locked <-> Unlocking -> Unlocked -> Locking`) with a monotonic `sessionEpoch: UInt64`. Any operation spanning `await` points verifies `sessionEpoch` before publishing leases, starting push tasks, or emitting session events—eliminating lock/unlock/sign-in interleaving races and cross-account setting/ticket leakage.
- Move Argon2id/PBKDF2 derivation, large Send/attachment streaming crypto, and bulk import parsing onto a dedicated **non-cooperative worker pool** so Swift's cooperative thread pool and other accounts never stall.

### 5.2 Cryptography & Memory-Safety Hardening

- **Multi-threaded NEON `CArgon2`**: Implement true lane parallelism (`pthreads` honoring `parallelism`), Apple Silicon NEON vectorization, and `-O3` cSettings in `Package.swift`. Enforce a safe Argon2 memory cap inside memory-constrained extensions.
- **Lock-Free Parallel `VaultKeyring`**: Inside `SymmetricCrypto`, acquire `ErasableBuffer`'s mutex only long enough to copy the 64-byte key into a stack `InlineArray<64, UInt8>` (erased in `defer`), release the mutex immediately, and execute `CCCrypt` + `HMAC<SHA256>` completely lock-free—restoring real multi-core scaling across `TaskGroup` workers.
- **Fail-Closed Zeroization & Pointer Safety**:
  - Replace pure-Swift constant-time comparison with Darwin `timingsafe_bcmp`.
  - Enforce `locked.erased` fail-closed guards across every key-access and equality API (`BlindIndexKey.token` must throw `.keyErased`, never return empty `Data()`).
  - Copy `SecKeyCreateDecryptedData` / `SecKeyCopyExternalRepresentation` outputs via `CFDataGetBytePtr` into controlled mutable `SecretBox` storage (eliminating immutable `CFData` CoW zeroization leaks), zero PKCS#7 padding slack before `removeSubrange`, fix `bindMemory`/`assumingMemoryBound` strict-aliasing UB, and release all `Unmanaged<CFError>` error paths.
  - Eliminate per-field `SymmetricKey` heap allocations where streaming HMAC/CCCrypt accepts raw spans directly.

### 5.3 Bitwarden Protocol Completeness & URI/PSL Engine

- **`CipherEnvelope` Strategy Family**: Support decrypting legacy `EncryptionType` `0` (`aesCbc256_B64`), `1`, `5`, `6`, legacy 32-byte `UserKey`, legacy type-0 binary attachments, and establish the clean seam for Bitwarden v2/v3 `COSE Encrypt0` (`7`). Default modern RSA wrapping to `.rsa2048_OaepSha256_B64` (type `3`) and accept RFC 5958 PKCS#8 v1 keys.
- **Passkey Interoperability & WebAuthn L3**:
  - Serialize `Fido2Credential.userHandle` in standard Base64 (matching official Bitwarden clients) and emit `"RSASSA-PKCS1-v1_5"` for RS256 `keyAlgorithm`.
  - Canonicalize `credentialId` to raw bytes before blind-index hashing; implement real WebAuthn `prf` (`hmac-secret`) key derivation and expand COSE algorithm / CBOR tag coverage.
- **Protocol Parity**: Decode and apply `SyncResponse.domains` (`equivalentDomains`, `globalEquivalentDomains`) and `policies`; model `userDecryptionOptions` (SSO / Key Connector / Trusted Device / Auth Requests) and Send v2 email-OTP fields; support cross-vault re-keying when moving ciphers between personal and organization vaults.
- **Unified UTS #46 PSL & Linear-Time Regex**:
  - Use identical UTS #46 IDNA normalization in both `Scripts/update-psl.py` and runtime `PublicSuffixList.toASCIIHostname`, validate all `psl.bin` trie offsets at load time (fail-closed, never silently collapsing to 1 label), separate supplemental multi-tenant heuristics from core PSL rules, and normalize IPv4/IPv6 via `inet_ntop`.
  - Support bare URIs with colons in path/query and `iosapp://`/`androidapp://` schemes in `BlindIndex`; align `.host`, `.startsWith`, `.exact`, and case-insensitive `.regex` semantics with Bitwarden; replace `NSRegularExpression` + heuristic ReDoS filtering with a guaranteed linear-time Thompson NFA/DFA engine.

---

## 6. Production SQLCipher Storage & Encrypted FTS5 Search

### 6.1 Database Durability, Performance & Hygiene

- **Backup Exclusion & File Protection**: Unconditionally mark the private database directory and SQLCipher files (`openvault.sqlite`, `-wal`, `-shm`) with `isExcludedFromBackup = true` (preventing iCloud restore bricking when local Keychain keys are absent), and re-apply `0o600` + `.completeUntilFirstUserAuthentication` after initial WAL creation.
- **Correct & Fast SQLCipher Initialization**:
  1. Call `sqlite3_key` as the **first** operation after `sqlite3_open_v2` (before `PRAGMA busy_timeout`).
  2. Pass the uniform 32-byte CSPRNG passphrase using SQLCipher raw-key hex syntax (`x'<64-hex>'`), eliminating 256,000 wasted PBKDF2-HMAC-SHA512 iterations on every open and iOS foreground resume.
  3. Pin `PRAGMA cipher_compatibility = 4` explicitly and set `PRAGMA synchronous = FULL` + `PRAGMA secure_delete = ON`.
  4. Checkpoint with `PRAGMA wal_checkpoint(TRUNCATE)` on clean close/suspend.
- **Concurrency & Schema Integrity**:
  - Introduce a **single-writer + bounded WAL read-connection pool** with per-connection **prepared statement caching**, eliminating read stalls during sync commits and 40,000+ repeated `sqlite3_prepare_v2` calls on large vaults.
  - Fix `attachment` primary key to `PRIMARY KEY(account_id, cipher_id, id)` and clear `outbox.folder_id` across *all* outbox rows (including parked conflict rows) on `deleteFolder`.
  - Enforce atomic single-transaction commits across all multi-table mutations (cipher/folder + outbox + blind indexes + passkey receipts + FTS5 updates).

### 6.2 Encrypted Full-Field FTS5 Search

`SQLCipher.xcframework` (4.17.0) ships with `FTS5` and the `trigram` / `unicode61` tokenizers compiled in.

**Strict Indexing Policy (Defense Against Search-Oracle Leakage)**:
- **Indexed**: `name`, username/subtitle, normalized domain & path (query string stripped), folder name, card brand/cardholder/last-4, non-sensitive identity fields (name/email/phone/company/address), SSH fingerprint & public-key comment, non-hidden custom field names & values (`type != .hidden`), and `notes` **strictly when `reprompt == 0`**.
- **Never Indexed**: `password`, `totp` seed, full card number & CVV, SSN / passport / license numbers, SSH private keys, passkey private keys, hidden custom field values, `passwordHistory`, and `notes`/custom fields for any item with `reprompt != 0`.

**Schema**:

```sql
CREATE TABLE cipher_search_meta (
    account_id TEXT NOT NULL,
    cipher_id TEXT NOT NULL,
    content_hash BLOB NOT NULL,   -- SHA-256(enc_name || enc_notes || enc_blob || folder_id || reprompt)
    name_folded TEXT NOT NULL,
    subtitle_folded TEXT NOT NULL,
    domains_folded TEXT NOT NULL,
    PRIMARY KEY (account_id, cipher_id)
);

CREATE VIRTUAL TABLE cipher_fts USING fts5(
    account_id UNINDEXED,
    cipher_id UNINDEXED,
    name,          -- BM25 weight 10.0
    subtitle,      -- BM25 weight 6.0
    uris,          -- BM25 weight 5.0
    folder,        -- BM25 weight 3.0
    fields,        -- BM25 weight 2.0
    notes,         -- BM25 weight 1.0
    tokenize = 'trigram case_sensitive 0 remove_diacritics 1'
);
```

**Incremental Indexing & Query Pipeline**:
- **O(changed) maintenance**: During sync and local mutations (inside the same SQLCipher transaction), compare `content_hash` and re-decrypt/re-index only mutated ciphers. Initial backfill runs in bounded background batches (250 items/batch) without blocking first paint.
- **Dual-path search**:
  - Queries whose space-separated tokens are all `>= 3` characters execute `cipher_fts MATCH` joined with `cipher` filters (`type`, `folder_id`, `unfiledOnly`, `collection_id`, `scope`) and ranked via `bm25(cipher_fts, 0, 0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)` plus favorite boost (`< 5 ms` at 20,000 items).
  - Queries containing `1–2` character tokens (e.g., short CJK terms or `"gh"`) fall back on the WAL read pool to `cipher_search_meta` substring/prefix matching.
- **Relevance preservation**: `VaultListViewModel` strictly preserves Core's BM25 rank order whenever `isSearchResult == true` instead of re-sorting by list sort order.
- **Zero-residue teardown**: Sign-out deletes all `cipher_fts` and `cipher_search_meta` rows for the account under `PRAGMA secure_delete = ON`.

---

## 7. Incremental Sync, Fail-Closed 3-Way Merge & Homelab Networking

### 7.1 Incremental Sync & Resilient SignalR

- **Entity-level SignalR sync**: Coalesce push notifications with a 300 ms debounce window; fetch individual updated/created ciphers via `GET /api/ciphers/{id}` instead of full `GET /api/sync`, collapsing bursts above a threshold into a single full sync.
- **Complete SignalR client**: Implement `/negotiate`, MessagePack with JSON fallback, active client WebSocket ping + receive timeout (detecting half-open mobile/VPN sockets), framing error propagation (no silent buffer-clear desync), bounded coalescing stream, proper `URLSession.finishTasksAndInvalidate()` cleanup, and circuit-breaking on permanent 401/revoked refresh tokens.
- **Sync throughput**: Compute blind indexes and FTS5 rows strictly for ciphers whose ciphertext/revision changed, and parallelize `ASCredentialIdentityStore` extraction without serial full-vault PKCS#8 re-parsing on unchanged items.

### 7.2 Dependency-Aware Outbox & Fail-Closed 3-Way Merge

- Extend offline outbox coverage to `trash`, `restore`, `archive`, `unarchive`, and attachments; block dependent cipher ops if their parent offline folder create fails; preserve `base_payload_json` from `serverCipher` during superseded in-place updates; include `folder_id` in outbox CAS `WHERE` clauses; and guard queued `.delete` ops against concurrent remote modifications.
- **Fail-closed 3-way merge**:
  - Transition merge candidates to an explicit `merging` state before releasing the mutation lock so concurrent local edits cannot slip in silently.
  - If `lastKnownRevisionDate` is missing/unparseable, `remote.edit == false`, lifecycle state changed in either direction (trash/restore/archive/unarchive), collection membership requires dedicated `PUT /api/ciphers/{id}/collections`, or CAS fails, **fail closed** (retry merge or park `.updateConflict`)—never falling through to an unconditional `PUT` overwrite.
- **Durable `ASCredentialIdentityPublisher`**: Track a persisted publish generation watermark; only advance in-memory/persisted state after OS API calls succeed with `state().isEnabled == true`; never call `replaceAll([singleItem])` before the initial baseline sync completes.

### 7.3 First-Class Self-Hosted Networking

- **Per-account transport configuration**: Support custom Root CA / SPKI pins (honoring explicit pins for self-signed homelab certificates instead of failing `SecTrustEvaluateWithError` unconditionally), mTLS client certificates (`NSURLAuthenticationMethodClientCertificate`), custom HTTP headers (e.g., Cloudflare Access `CF-Access-Client-Id`/`Secret`), and optional split-origin `notificationsURL` / `iconsURL` (fixing official Bitwarden Cloud push and icons).
- **Auth middleware hardening**: Propagate caller cancellation across single-flight token refreshes, always return the latest installed grant for the active lease, and treat rotated refresh-token Keychain persistence failures as hard errors rather than silently discarding them (`_ = try?`).
- **Privacy-first `WebsiteIconFetcher`**: Default to `enabled = false` (explicit opt-in); expand SSRF/internal filters to cover `.ts.net`, `.box`, `.fritz.box`, `*.nip.io`, `*.sslip.io`, `*.xip.io`; add negative caching, bounded concurrency semaphore, and restrict `ImageIO` decoding to PNG/JPEG/WebP.

---

## 8. Anti-Rollback Streaming Projections (`.ovsnap v2` & Idempotent Inbox)

### 8.1 `.ovsnap v2` & `recents.ovrec`

- **Split hot vs. cold metadata**: Store `recentCipherIDs` in a separate tiny AES-GCM-sealed `recents.ovrec` file (`< 8 KiB`) so `recordUse` never rewrites full vault snapshots.
- **Anti-rollback monotonic watermark**: Persist per-account `minGeneration: UInt64` in shared Data Protection Keychain (`AutoFillControlPlane`). `openSnapshot` strictly requires `reader.generation == pointer.generation && reader.generation >= minGeneration`, blocking downgrade attacks via the App Group `current` pointer and preventing generation reset to `1` if `current` is deleted.
- **Single-flight debounced streaming publisher**: Route all publish triggers—manual sync, **SignalR push sync** (fixing the current omission), local CRUD, `emptyTrash`, `importVault`, and inbox drain—through one per-account coalesced publisher fenced by monotonic generation. Stream pages directly to the temp `fd` instead of assembling a full multi-MB `fileData` buffer in RAM, and eliminate CoW-defeating page-cache erasure.
- **Bounds hardening**: Replace unchecked `off + UInt64(len)` and `off_t(...)` casts with overflow-safe arithmetic.

### 8.2 Strictly Streaming `VaultReader` (`< 25 MB` Peak RAM)

- **Delete `snapshot.allActiveCiphers()` completely**.
- Rewrite `searchCandidates`, `textInsertableItems`, and `recentLoginCiphers` fallback to iterate via `forEachCipherPage` with a bounded Top-K heap and keystroke debouncing in `CredentialProviderViewController`, guaranteeing safe headroom beneath iOS AutoFill extension jetsam limits even for 20,000-item vaults.
- Eliminate main-thread `DispatchSemaphore.wait` blocking in `CredentialProviderViewController.report*` callbacks, add biometric retry UX on picker failure, and avoid scheduling dead post-termination macOS clipboard timers inside the extension.

### 8.3 Self-Healing Idempotent `AutoFillEventInbox`

- **Coalesced `signCount` files**: Write `StagedPasskeySignCount` to a deterministic per-`(cipherID, credentialID)` filename (`sc-<sha256Prefix>.ovevt`) via atomic replace, eliminating 512-file inbox saturation and fixing `signCount = 0` reuse on un-drained staged passkey assertions.
- **Crash-safe drain**: Enforce per-account single-flight drain; persist idempotency receipts for staged password saves before acknowledging; never acknowledge/delete credential updates or `signCount` events on transient DB/lock errors; link `passkey_import_receipt.outbox_id` even when coalescing onto an existing outbox row.
- **Multi-generation `AutoFillWriteOnlyBox`**: Retain previous private keys alongside newly rotated keys during grace windows and never silently overwrite an existing keypair on transient Keychain read failures, preventing permanent `.quarantine` data loss.

---

## 9. Unified Presentation, Security Hygiene, Distribution & 4-Gate Verification

### 9.1 Unified `VaultUI` & Reactive Hygiene

- **Decouple `SessionPhase` from mutable metadata**: Represent `SessionPhase` solely as `.signedOut`, `.locked(accountID)`, `.unlocked(accountID)` while storing `AccountInfo` / `lastSyncedAt` in separate `@Observable` properties—eliminating full macOS workspace destruction (`workspaceRenderID`) on sync and collapsing the 4–5x redundant unlock/sync refresh storm into a single pass.
- **Multi-window safety**: Use single-instance `Window("OpenVault", id: "main")` (or per-window navigation/detail view models) on macOS so Menu Bar "Open OpenVault" never creates competing windows sharing a singleton `MacAppState`.
- **Eliminate UI duplication & dead paths**:
  - Delete `MacSettingsSceneView` and `ItemDetailScreen+InPlaceEdit`'s 34 `@State` properties; share one canonical `SettingsScreen` + `ItemEditViewModel` so custom fields, URI match types, reprompt, timeout actions, and error banners work identically across macOS and iOS.
  - Fix Menu Bar "Unlock with Touch ID" (invoking Core Option A biometrics directly instead of the `nil`-returning `MacPlatformBridge` stub) and drive Menu Bar TOTP with `TimelineView(.periodic(from: .now, by: 1))`.
  - Implement Master Password Reprompt modal UX (including for trash/archive/delete), Multi-Account switcher & add-account flow, Attachment upload/download UI, and macOS `SyncStatusScreen` conflict-resolution navigation.
  - Fix `MacSSHApprovalPanel` dwell animation ordering, iOS `shouldLock(for: .screenLock)`, and global iOS touch/keyboard activity monitoring so auto-lock never fires mid-edit.

### 9.2 Practical Endpoint Privacy & Auxiliary Engine Upgrades

- **UI secret hygiene**: Use `SecureField` + `.autocorrectionDisabled()` on all sensitive edit fields; default macOS windows to `NSWindow.sharingType = .none` (configurable if needed) and honor `UIScreen.isCaptured` on iOS; add `changeCount`-tracked `clearIfOwned()` to `IOSClipboard` and invoke it on lock/sign-out; unify username clipboard policy; clean up staged iOS Send temp files immediately after upload/dismissal.
- **Audit & Transfer**: Upgrade `PasswordStrengthEvaluator` with a zxcvbn-grade dictionary/combinatoric engine (unifying `PasswordGenerator` and `VaultAudit` strength thresholds and fixing the 8-vs-32 symbol entropy mismatch), add opt-in HIBP k-anonymity breach checking, standalone missing-2FA and expiring-card findings, and click-to-open navigation. Expand `VaultTransfer` to support Bitwarden account-encrypted JSON, KeePass `.kdbx`, Apple/FIDO2 Credential Exchange Format (CXF), ZIP64 `.1pux` with passkeys, and per-item warning isolation instead of full-import aborts.

### 9.3 Packaging, Distribution & 4-Gate CI Verification

- **Baseline & Export Pipelines**: Align `Package.swift` and `Config/project.yml` to `iOS 26.0 / macOS 26.0`. Fix `Scripts/export-macos.sh` (remove unbound `$PROFILE`, switch notarization/release path to proper `xcodebuild archive` + `exportArchive` with `Developer ID Application` + Developer ID provisioning profiles) and add `.ipa` archive/export support to `Scripts/build-ios.sh`. Keep `README.md` and `docs/ARCHITECTURE.md` synchronized with every phase.
- **4 Mandatory Verification Gates**:
  1. **Unit & Property Gate**: Full `swift test` including `VaultCoreAPIMacros` expansion tests and `VaultUI` view-model/view tests.
  2. **Bitwarden Protocol Interop Golden Gate**: Cross-client vector tests against official Bitwarden/Vaultwarden fixtures (all supported `EncryptionType`s, passkey `userHandle`/RS256, equivalent domains, PSL/UTS #46, URI match types).
  3. **Real Multi-Process E2E Gate**: Exercises actual macOS/iOS app shells, `OpenVaultCore.app` Mach Agent (`core-ui` + `core-ssh`), `OpenVaultSSHBridge` (including locked & quit-app SSH signing), and `OpenVaultAutoFill.appex`.
  4. **Scale, Memory & Fault-Injection Gate**: 20,000-item vault benchmark verifying `< 25 MB` AutoFill peak RAM, `< 5 ms` FTS5 search, crash-recovery consistency across outbox/inbox/3-way merge, and lock-time zero-Core-PID verification.

---

## 10. Phased Rollout Plan

| Phase | Scope & Deliverables | Exit Verification Gate |
|---|---|---|
| **Phase 0 — P0 Triage (Zero Breaking Layout Moves)** | Fix iOS `isExcludedFromBackup`; fix 3-way merge CAS-failure overwrite & `lastKnownRevisionDate` fail-open; fix `ASCredentialIdentityStore` cold-launch wipe & swallowed errors; fix macOS lock-time XPC respawn, app-quit lock teardown, Menu Bar Touch ID no-op, sync workspace teardown, and `export-macos.sh` `$PROFILE` crash; fix `SymmetricCrypto` mutex serialization, `XPCBinaryCodec` O(N²), `VaultReader.allActiveCiphers()`, SignalR missing snapshot publish, and `OpenVaultSSHBridge` security regressions (`session-bind` verify, ad-hoc rejection, non-blocking socket, retained connection). | All existing 372+ tests green; new regression tests covering every P0 bug; `verify-security-boundaries.sh` passes on built `.app`. |
| **Phase 1 — `@CoreRPC` Macro IPC & `SMAppService` Mach Agent Core** | Implement `VaultCoreAPIMacros` (`@CoreRPC` / `@RPCMethod`) + `"OVRP"` Binary Plist + single-pass `FileHandle` streaming; delete `XPCDistributedActorSystem`, `XPCBinaryCodec`, `VaultCoreDistributedActor`; extract `VaultSSHWire`; convert `OpenVaultCore` to nested `LSBackgroundOnly` `OpenVaultCore.app` Mach Agent with `core-ui` / `core-ssh`, build-time plist rendering, `CoreAgentPreflight`, headless Touch ID SSH signing, and `openvault://ssh-approval/<id>`. | Macro expansion & wire compatibility tests; physical Mac verification of locked & quit-app `ssh` signing, `Cmd+Q` / crash Core `_exit(0)`, and `.requiresApproval` recovery UI. |
| **Phase 2 — Core FSM, SQLCipher FTS5, Incremental Sync & Homelab Network** | Split `VaultContainer` into `VaultHub` + per-account `AccountSessionActor` FSM + non-cooperative KDF/bulk pool; SQLCipher raw-key + pinned pragmas + WAL read pool + statement cache + `cipher_fts` / `cipher_search_meta`; entity-level debounced SignalR + `/negotiate` + heartbeat; full offline outbox + fail-closed `merging` 3-way merge; per-account custom CA/SPKI/mTLS/headers + opt-in SSRF-hardened icon fetcher. | 20k-item FTS5 benchmark (`< 5 ms`, zero secret/reprompt leakage); live Vaultwarden integration tests with homelab TLS/mTLS & concurrent conflict fault-injection. |
| **Phase 3 — Anti-Rollback `.ovsnap v2`, Hardened Crypto & Protocol Parity** | `.ovsnap v2` + `recents.ovrec` + Keychain `minGeneration` + single-flight debounced streaming publisher; coalesced `signCount` / password receipts / multi-generation `AutoFillWriteOnlyBox`; multi-threaded NEON `CArgon2`; CoW-safe `CFData` & `timingsafe_bcmp`; `CipherEnvelope` (`0..7`), Passkey interop + real PRF, `equivalentDomains` & `policies`, unified UTS #46 PSL & linear-time regex. | AutoFill 20k-item memory test (`< 25 MB` peak); rollback-attack & inbox-crash tests; Bitwarden interop golden vector suite. |
| **Phase 4 — 6-Module Convergence, Unified `VaultUI`, Packaging & 4-Gate CI** | Consolidate 18 SwiftPM targets into 6 modules; unify `SettingsScreen` & `ItemEditViewModel`; ship Reprompt UI, multi-account switcher, attachments UI, macOS SyncStatus, live Menu Bar TOTP, `SecureField` / `sharingType = .none` / iOS clipboard & activity monitor; upgrade Audit & Transfer; align iOS/macOS 26.0; ship Developer ID `archive`/`exportArchive` + iOS `.ipa` + full 4-gate CI & refreshed docs. | Clean 6-module build graph; full 4-gate CI green on macOS & iOS; updated `README.md` & `docs/ARCHITECTURE.md`. |

---

## 11. Explicit Trade-Offs & Non-Goals

- **Developer ID First vs. Mac App Store**: Using `SMAppService` Mach Agents and `temporary-exception.mach-lookup.global-name` / `home-relative-path.read-write` prioritizes direct Developer ID / local signed macOS distribution with first-class SSH Agent support. A future Mac App Store variant remains cleanly possible as an outer packaging target (embedded `XPCService` without `OpenVaultSSHBridge`) sharing 100% of `VaultCore` and `VaultUI`.
- **Login Items Visibility & Install Location**: `SMAppService` exposes a single OpenVault background toggle in macOS System Settings -> Login Items & Extensions and requires installation outside read-only DMGs / App Translocation; `CoreAgentPreflight` makes both conditions explicit and recoverable.
- **Encrypted FTS5 At-Rest Footprint**: Storing `cipher_fts` inside SQLCipher trades ~15–25% encrypted DB size and modest write amplification for instant full-field search with zero unlock-time index rebuild spikes, while strict field allowlisting + `reprompt` exclusion + full-page AES-256-CBC encryption + `secure_delete = ON` + `isExcludedFromBackup = true` bound at-rest exposure.
- **Compile-Time `swift-syntax` Cost**: Adding `VaultCoreAPIMacros` adds initial clean-build time for the host macro plugin in exchange for a true single source of truth across ~45 IPC methods with zero runtime dependency overhead.
- **Modern Platform Floor (iOS 26 / macOS 26)**: Intentionally drops legacy OS conditional branches to keep `VaultUI` native to Swift 6.2 and Liquid Glass.
