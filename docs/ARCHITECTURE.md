# OpenVault Architecture

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for macOS 26.0, iOS 26.0, and iPadOS 26.0 with **zero third-party SwiftPM dependencies**. It follows an **online-first, single-active personal vault** host architecture paired with a **zero-network AutoFill extension** and an isolated **macOS-only SSH Agent**.

---

## 1. Module Topology

OpenVault is organized into six SwiftPM libraries (plus vendored `CArgon2`) and four XcodeGen targets (`project.yml`).

```mermaid
flowchart LR
    CArgon2["CArgon2 (C)"] --> VaultPrimitives
    VaultPrimitives --> VaultAutoFillEngine
    VaultPrimitives --> VaultCore
    VaultAutoFillEngine --> VaultCore
    VaultCore --> VaultSSHAgent["VaultSSHAgent (macOS only)"]
    VaultDesignSystem["VaultDesignSystem (Zero-Dep)"] --> VaultUI
    VaultPrimitives --> VaultUI
    VaultAutoFillEngine --> VaultUI
    VaultCore --> VaultUI

    VaultCore --> MacApp["OpenVault (macOS)"]
    VaultSSHAgent --> MacApp
    VaultUI --> MacApp
    VaultDesignSystem --> MacApp
    VaultCore --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultUI --> IOSApp
    VaultDesignSystem --> IOSApp
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultDesignSystem --> AutoFillAppex
```

| Target | Responsibility | Key Dependencies |
| --- | --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` (`20190702`) for Argon2id KDF. | None |
| `VaultPrimitives` | Cryptography (`SecretBox`, `SymmetricCrypto`, `ASN1DER`, `StrictBase64`, `KDF`, `KeyStretch`, `SendCryptography`, `TOTP`, `BlindIndex` domain/IP normalization, compact `PublicSuffixList` + UTS #46 / RFC 3492 Punycode), Bitwarden wire models (`CipherPayload`, `EncString`, `CipherResponse`, `PlaintextCipher`, `CipherSummary`, `SyncResponse`, `SendResponse`), FIDO2/WebAuthn (`CBOR`, `Fido2Authenticator`, `CredentialKey`), and password/passphrase/username generators. | `CArgon2` |
| `VaultAutoFillEngine` | Least-privilege AutoFill engine: personal `VaultKeyring` (JIT `decryptDetail`, direct `CipherPayload` support), `VaultReader`, single-sealed `OVS2` `AutoFillSnapshotStore`, `AutoFillAccessStateStore`, encrypted App Group `AutoFillEventInbox`, `ConditionalPasskeyUpgradeTicketStore`, and `KeychainBridge`. **Never imports `VaultCore`, `VaultUI`, or `SQLite3`.** | `VaultPrimitives` |
| `VaultCore` | Host runtime: `HostContainerBootstrap`, `VaultFileStore` (atomic JSON cache on a dedicated `DispatchSerialQueue` executor), single-active `VaultSession` actor with incremental per-item/per-folder index updates, `VaultSyncService`, `SystemCredentialIdentityPublisher`, `KeychainSessionTokenStore`, `BitwardenAPIClient` + `URLSession.bytes` `HTTPTransport` + `AuthMiddleware`, `VaultKeyring+HostCiphers`, `VaultKeyring+SendsAndAttachments`, and the `SSHAgentManaging` seam. | `VaultPrimitives`, `VaultAutoFillEngine` |
| `VaultSSHAgent` | macOS-only lightweight OpenSSH agent (`SSHAgentServer`, `SSHAgentController`, `SSHSigningKey`, `SSHPeerIdentity`, `SSHApprovalCache`). Linked exclusively into `OpenVault` (macOS); never compiled or linked into iOS or AutoFill extensions. | `VaultPrimitives`, `VaultAutoFillEngine`, `VaultCore` |
| `VaultDesignSystem` | Zero-dependency SwiftUI design tokens (`VaultTokens`, `VaultMotion`, `Components`, `MotionComponents`, `OTPRingMath`, `PasswordStrengthStyle`) built directly on native macOS 26 / iOS 26 Liquid Glass (`.glassEffect`, `.buttonStyle(.glass)`). | None |
| `VaultUI` | Host-only shared SwiftUI screens, `@MainActor @Observable VaultStore` (single source of truth for lifecycle `SessionPhase`, policy, synchronous in-memory search/filter projections), focused ViewModels backed directly by `UserDefaults` and `PlaintextCipher`, `SessionTimeoutCoordinator`, and `WorkspaceCommandCoordinator`. Never linked into `OpenVaultAutoFill.appex`. | `VaultDesignSystem`, `VaultPrimitives`, `VaultAutoFillEngine`, `VaultCore` |

---

## 2. Three-Layer Cipher Model (Personal Vault Only)

Cipher data flows through three concrete representations without intermediate JSON re-encoding:

1. **`CipherResponse`** (Wire & Disk): Bitwarden E2EE (`EncString`) payload returned by Vaultwarden and stored verbatim inside `vault-cache.json`; bridged directly into `CipherRecordInput` with its decoded `CipherPayload`.
2. **`PlaintextCipher`** (Domain & Edit): Mutable decrypted value model produced by JIT `VaultSession.cipherDetail(id:)` and bound directly by `ItemDetailViewModel` and `ItemEditViewModel` (with `Equatable` dirty detection).
3. **`CipherSummary`** (List & Search): Zero-secret display metadata (`name`, `subtitle`, `domains`, `hasTOTP`, `hasPasskey`, `favorite`, `reprompt`, `folderID`, scope timestamps) projected in memory and updated incrementally on single-item and folder mutations.

Organizations and Collections are intentionally out of scope for this personal client; `VaultSyncService` skips remote ciphers with `organizationId != nil`.

---

## 3. Atomic Encrypted File Storage (`VaultFileStore`)

Local storage lives under the app-private `Application Support/OpenVault/` directory (`0o700` directories, `0o600` files, `isExcludedFromBackup = true`, iOS `FileProtectionType.complete`, Foundation `.atomic` replacement) and executes serially on a dedicated `DispatchSerialQueue` executor off Swift's cooperative thread pool:

- `accounts.json`: Registered account metadata, KDF parameters, `protectedUserKey`, `lastSyncDate`, and `activeAccountID`.
- `preferences.json`: Global `CorePolicySnapshot` (auto-lock, clipboard lifetime, appearance, macOS SSH agent policy). Fails closed on read error rather than overwriting preferences.
- `accounts/<accountTag>/vault-cache.json`: Rebuildable server mirror of E2EE `CipherResponse` / `FolderResponse` records, `VaultSyncState`, and equivalent domains. Corrupt mirrors recover cleanly on unlock so sync can rebuild them.
- `accounts/<accountTag>/local-state.json`: Device-local state (recent use timestamps, E2EE encrypted generator history, passkey import receipts, cached SSH public identities, AutoFill access mode).

Because `VaultFileStore` keeps zero long-lived file descriptors open, iOS requires no SQLite background suspension plumbing (`0xdead10cc` is eliminated by construction). OAuth refresh tokens, 2FA remembered-device tokens, Homelab custom HTTP header secrets, and biometric envelopes live strictly in Data Protection Keychain.

---

## 4. Single-Active Concurrency (`VaultSession` + `VaultStore`)

- **Multi-account storage, single-active unlock:** `VaultSession` allows storing multiple accounts while enforcing that at most one account is unlocked in `VaultKeyring` at any moment. Switching accounts or locking immediately increments `generation: UInt64`, erases `UserKey`, clears in-memory summaries/search docs/Send caches, cancels background sync, and revokes active `AuthMiddleware` grants.
- **Incremental in-memory projections:** Single-item edits, favorite toggles, permanent deletes, and folder CRUD update `cachedSummaries`, `cachedSearchDocs`, `cachedIdentityProjections`, `cachedAutoFillDisplays`, and folder counts incrementally without re-decrypting the entire vault. `drainAutoFillInbox()` batches derived-projection refreshes to a single pass at the end of a drain.
- **Full-replacement OS AutoFill publishing:** On unlock/sync/mutation, `SystemCredentialIdentityPublisher` publishes the active account's logins and passkeys via atomic `ASCredentialIdentityStore.replaceCredentialIdentities(_:)`, and wipes them on sign-out or switch.
- **Reactive UI state (`VaultStore`):** A single `@MainActor @Observable VaultStore` consumes `VaultSession.events()` (`AsyncStream<VaultEvent>`), driving accounts, active phase, `contentGeneration`, `vaultRevision`, summaries, folders, sync diagnostics, and SSH agent status across macOS and iOS shells.

---

## 5. Zero-Network AutoFill & Passkey Extension (`OVS2`)

`OpenVaultAutoFill.appex` remains sandboxed without network entitlements and without linking `VaultCore`, `VaultSSHAgent`, or `VaultUI`:

- **Single-sealed `OVS2` snapshot (`AutoFillSnapshotStore`):** A single fully AES-256-GCM authenticated file (`<accountTag>.ovsnap`) under `<AppGroup>/snapshots/` keyed by `HKDF(UserKey)`, written atomically (`0o600`, iOS `.completeFileProtection`, `isExcludedFromBackup = true`). Excludes SSH keys and archived/trashed items.
- **Access control (`AutoFillAccessStateStore`):** Tracks the active account, access mode (`.activeAppSession` or `.independentBiometric`), and `hostUnlocked` flag in the shared App Group Keychain.
- **Encrypted App Group event queue (`AutoFillEventInbox`):** Newly saved passwords, registered passkeys, in-place coalesced WebAuthn `signCount` updates, and relying-party credential update reports are persisted in `<AppGroup>/inbox/<accountTag>.ovbox` (AES-256-GCM sealed under a 32-byte key in shared Keychain, with 24-hour expiry for orphaned drafts) and drained online by `VaultSession.drainAutoFillInbox()`.

---

## 6. Networking & macOS SSH Agent

- **Ephemeral `URLSession.bytes` transport & Homelab headers:** `HTTPTransport` enforces zero cookies, zero HTTP caching, strict redirect blocking (`DirectHTTPDelegate`), and streaming byte-cap enforcement. Per-account custom HTTP headers (such as Cloudflare Access service tokens) live in host-private Keychain and are strictly scoped to the configured server origin. Single-flight OAuth refresh in `AuthMiddleware` preserves an in-flight refresh across caller cancellation and retries expired access tokens once on HTTP 401.
- **macOS SSH Agent (`VaultSSHAgent`):** Event-driven `DispatchSource` Unix domain socket server (`~/.openvault/agent.sock`) serving read-only OpenSSH agent protocol (`REQUEST_IDENTITIES`, `SIGN_REQUEST`) for CryptoKit-native Ed25519 and ECDSA (`nistp256`/`384`/`521`) keys. Authenticates local peers via `getpeereid` UID matching + `proc_pidpath` (compatible with Homebrew/Nix `git` and `ssh`) and gates signing behind headless system `LAContext` Touch ID approval with `SSHApprovalPolicyPreference` caching that wipes automatically on vault lock.

---

## 7. Security Boundaries & Verification

Static and bundle-level invariants enforced by `./Scripts/verify-security-boundaries.sh`:

- Personal direct-distribution macOS host carries only `application-groups` and `keychain-access-groups` (zero temporary sandbox exceptions or `disable-library-validation`).
- Zero `SQLite3`, `SQLCipher`, or `swift-syntax` dependencies across `Sources/` and `Package.swift`.
- `OpenVaultAutoFill.appex` remains sandboxed with zero network entitlements and never links or imports `VaultCore`, `VaultSSHAgent`, or `VaultUI`.
- Strict separation between process-private Keychain (OAuth refresh tokens, remembered-device tokens, Homelab custom HTTP header values) and shared App Group Keychain (biometric unlock envelopes, `AutoFillAccessState`, `AutoFillEventInbox` wrapping key, conditional passkey upgrade ticket).
- `VaultFileStore.swift` never persists `refreshToken`, `rememberedDevice`, or `biometricEnvelope`.
