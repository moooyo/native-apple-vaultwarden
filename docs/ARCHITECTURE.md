# OpenVault Architecture

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for macOS 26.0, iOS 26.0, and iPadOS 26.0 with **zero third-party SwiftPM dependencies**. It follows an **online-first, single-active personal vault** host architecture paired with a **zero-network AutoFill extension**.

---

## 1. Module Topology

OpenVault is organized into five SwiftPM libraries (plus vendored `CArgon2`) and four XcodeGen targets (`project.yml`).

```mermaid
flowchart LR
    CArgon2["CArgon2 (C)"] --> VaultPrimitives
    VaultPrimitives --> VaultAutoFillEngine
    VaultPrimitives --> VaultCore
    VaultAutoFillEngine --> VaultCore
    VaultDesignSystem["VaultDesignSystem (Zero-Dep)"] --> VaultUI
    VaultPrimitives --> VaultUI
    VaultAutoFillEngine --> VaultUI
    VaultCore --> VaultUI

    VaultCore --> HostApps["OpenVault (macOS / iOS)"]
    VaultUI --> HostApps
    VaultDesignSystem --> HostApps
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultDesignSystem --> AutoFillAppex
```

| Target | Responsibility | Key Dependencies |
| --- | --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` (`20190702`) for Argon2id KDF. | None |
| `VaultPrimitives` | Cryptography (`SecretBox`, `SymmetricCrypto`, `ASN1DER`, `StrictBase64`, `KDF`, `KeyStretch`, `SendCryptography`, `TOTP`, `BlindIndex` domain/IP normalization, `PublicSuffixList`), Bitwarden wire models (`CipherPayload`, `EncString`, `CipherResponse`, `PlaintextCipher`, `CipherSummary`, `SyncResponse`, `SendResponse`), FIDO2/WebAuthn (`CBOR`, `Fido2Authenticator`, `CredentialKey`), and password/passphrase/username generators. | `CArgon2` |
| `VaultAutoFillEngine` | Least-privilege AutoFill engine: personal `VaultKeyring` (JIT `decryptDetail`), `VaultReader`, single-sealed `OVS2` `AutoFillSnapshotStore`, `AutoFillAccessStateStore`, encrypted App Group `AutoFillEventInbox`, `ConditionalPasskeyUpgradeTicketStore`, and `KeychainBridge`. **Never imports `VaultCore`, `VaultUI`, or `SQLite3`.** | `VaultPrimitives` |
| `VaultCore` | Host runtime: `HostContainerBootstrap`, `VaultFileStore` (atomic JSON cache), single-active `VaultSession` actor, `VaultSyncService`, `SystemCredentialIdentityPublisher`, `KeychainSessionTokenStore`, `BitwardenAPIClient` + streaming `HTTPTransport` + `AuthMiddleware`, `VaultKeyring+HostCiphers`, `VaultKeyring+SendsAndAttachments`, and macOS `SSHAgentServer` / `SSHAgentController`. | `VaultPrimitives`, `VaultAutoFillEngine` |
| `VaultDesignSystem` | Zero-dependency SwiftUI design tokens (`VaultTokens`, `VaultMotion`, `GlassResolution`, `Components`, `OTPRingMath`, `PasswordStrengthStyle`) shared by host apps and `OpenVaultAutoFill.appex`. | None |
| `VaultUI` | Host-only shared SwiftUI screens, `@MainActor @Observable VaultStore` (single source of truth for lifecycle `SessionPhase`, policy, synchronous in-memory search/filter projections), focused ViewModels (`VaultListViewModel`, `ItemDetailViewModel`, `ItemEditViewModel`, `CodesViewModel`, `GeneratorViewModel`, `SendWorkspaceViewModel`, `SettingsViewModel`, `SyncStatusViewModel`, `LoginViewModel`, `UnlockViewModel`), `SessionTimeoutCoordinator`, and `WorkspaceCommandCoordinator`. Never linked into `OpenVaultAutoFill.appex`. | `VaultDesignSystem`, `VaultPrimitives`, `VaultAutoFillEngine`, `VaultCore` |

---

## 2. Three-Layer Cipher Model (Personal Vault Only)

Cipher data flows cleanly through three concrete representations — no intermediate DTOs or RBAC patch layers:

1. **`CipherResponse`** (Wire & Disk): Bitwarden E2EE (`EncString`) payload returned by Vaultwarden and stored verbatim inside `vault-cache.json`.
2. **`PlaintextCipher`** (Domain & Edit): Mutable decrypted value model produced by JIT `VaultSession.cipherDetail(id:)` and bound directly by `ItemDetailViewModel` and `ItemEditViewModel` (with `Equatable` dirty detection).
3. **`CipherSummary`** (List & Search): Zero-secret display metadata (`name`, `subtitle`, `domains`, `hasTOTP`, `hasPasskey`, `favorite`, `reprompt`, `folderID`, scope timestamps) projected in memory for instant filtering and sorting.

Organizations and Collections are intentionally out of scope for this personal client; `VaultSyncService` skips remote ciphers with `organizationId != nil`.

---

## 3. Atomic Encrypted File Storage (`VaultFileStore`)

Local storage lives under the app-private `Application Support/OpenVault/` directory (`0o700` directories, `0o600` files, `isExcludedFromBackup = true`, iOS `FileProtectionType.complete`, Foundation `.atomic` replacement):

- `accounts.json`: Registered account metadata, KDF parameters, `protectedUserKey`, and `activeAccountID`.
- `preferences.json`: Global `CorePolicySnapshot` (auto-lock, clipboard lifetime, appearance, macOS SSH agent policy).
- `accounts/<accountTag>/vault-cache.json`: Rebuildable server mirror of E2EE `CipherResponse` / `FolderResponse` records, `VaultSyncState`, and equivalent domains.
- `accounts/<accountTag>/local-state.json`: Device-local state (recent use timestamps, E2EE encrypted generator history, passkey import receipts, cached SSH public identities, AutoFill access mode).

Because `VaultFileStore` keeps zero long-lived file descriptors open, iOS requires no SQLite background suspension plumbing (`0xdead10cc` is eliminated by construction). OAuth refresh tokens, 2FA remembered-device tokens, Homelab custom HTTP header secrets, and biometric envelopes are never written to `VaultFileStore` — they live strictly in Data Protection Keychain.

---

## 4. Single-Active Concurrency (`VaultSession` + `VaultStore`)

- **Multi-account storage, single-active unlock:** `VaultSession` allows storing multiple accounts while enforcing that at most one account is unlocked in `VaultKeyring` at any moment. Switching accounts or locking immediately increments `generation: UInt64`, erases `UserKey`, clears in-memory summaries/search docs/Send caches, cancels background sync, and revokes active `AuthMiddleware` grants.
- **Direct in-memory query & search:** `VaultSession.queryCiphers(filter:sort:)` evaluates scope, type, folder, favorites, TOTP/passkey facets, non-secret `SearchDocumentCipher` token scoring, and sort order directly in memory without pagination.
- **Full-replacement OS AutoFill publishing:** On unlock/sync/mutation, `SystemCredentialIdentityPublisher` publishes the active account's logins and passkeys via atomic `ASCredentialIdentityStore.replaceCredentialIdentities(_:)`, and wipes them on sign-out or switch.
- **Reactive UI state (`VaultStore`):** A single `@MainActor @Observable VaultStore` consumes `VaultSession.events()` (`AsyncStream<VaultEvent>`), driving accounts, active phase, `contentGeneration`, `vaultRevision`, summaries, folders, sync diagnostics, and SSH agent status across macOS and iOS shells.

---

## 5. Zero-Network AutoFill & Passkey Extension (`OVS2`)

`OpenVaultAutoFill.appex` operates without network entitlements and without linking `VaultCore` or `VaultUI`:

- **Single-sealed `OVS2` snapshot (`AutoFillSnapshotStore`):** A single fully AES-256-GCM authenticated file (`<accountTag>.ovsnap`) under `<AppGroup>/snapshots/` keyed by `HKDF(UserKey)`, written atomically (`0o600`, iOS `.completeFileProtection`, `isExcludedFromBackup = true`) with zero long-lived open file descriptors. Excludes SSH keys and archived/trashed items.
- **Access control (`AutoFillAccessStateStore`):** Tracks the active account, access mode (`.activeAppSession` or `.independentBiometric`), and `hostUnlocked` flag in the shared App Group Keychain.
- **Encrypted App Group event queue (`AutoFillEventInbox`):** Newly saved passwords, registered passkeys, in-place coalesced WebAuthn `signCount` updates, and relying-party credential update reports are persisted in `<AppGroup>/inbox/<accountTag>.ovbox` (AES-256-GCM sealed under a single 32-byte key in shared Keychain, with 24-hour expiry for orphaned drafts) and drained online by `VaultSession.drainAutoFillInbox()`.

---

## 6. Networking & macOS SSH Agent

- **Streaming HTTP transport & Homelab headers:** Ephemeral `URLSession` (`URLSession.bytes(for:delegate:)`) enforces zero cookies, zero HTTP caching, strict redirect blocking, and streaming byte-cap enforcement. Per-account custom HTTP headers (such as Cloudflare Access service tokens) live in host-private Keychain and are strictly scoped to the configured server origin. Single-flight OAuth refresh in `AuthMiddleware` preserves an in-flight refresh across caller cancellation so single-use refresh tokens are never lost.
- **macOS SSH Agent:** `SSHAgentServer` serves read-only OpenSSH agent protocol (`REQUEST_IDENTITIES`, `SIGN_REQUEST`, `session-bind@openssh.com`) over a sandboxed Unix domain socket backed by `VaultFileStore` and `VaultKeyring`, gating CryptoKit-native Ed25519 / ECDSA OpenSSH user signing (with RSA-SHA2 host-key verification for `session-bind@openssh.com`) behind headless system `LAContext` Touch ID approval, library-validation-enforced peer authentication, and enforced `SSHApprovalPolicyPreference` ceilings.

---

## 7. Security Boundaries & Verification

Static and bundle-level invariants enforced by `./Scripts/verify-security-boundaries.sh`:

- Zero `com.apple.security.temporary-exception.*` or `disable-library-validation` entitlements on any app or extension target.
- Zero `SQLite3`, `SQLCipher`, or `swift-syntax` dependencies across `Sources/` and `Package.swift`.
- `OpenVaultAutoFill.appex` carries zero network entitlements and never links or imports `VaultCore` or `VaultUI`.
- Strict separation between process-private Keychain (OAuth refresh tokens, remembered-device tokens, Homelab custom HTTP header values) and shared App Group Keychain (biometric unlock envelopes, `AutoFillAccessState`, `AutoFillEventInbox` wrapping key).
- `VaultFileStore.swift` never persists `refreshToken`, `rememberedDevice`, or `biometricEnvelope`.
