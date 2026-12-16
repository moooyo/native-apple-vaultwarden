# OpenVault Architecture (V9)

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0** built around **4 clean SwiftPM modules** and a single external infrastructure dependency ([GRDB.swift](https://github.com/groue/GRDB.swift) over Apple's system `libsqlite3`).

V9 eliminates unnecessary enterprise abstractions (multi-account residue, 7-actor tangle, hand-rolled C SQLite bindings, offline AutoFill outbox dead-lettering, shell ViewModels/Coordinators, and hand-rolled RSA BigInt) in favor of a **single-account, single-entry serialized `VaultEngine`**, **direct-network interactive AutoFill** paired with a **minimal write-only X25519 `HeadlessEventQueue`** for Safari's non-UI callbacks, **pure Apple CryptoKit `VaultSSHAgent`**, and a **true Store-First `VaultStore` UI**.

---

## 1. Module Topology

Four SwiftPM libraries (plus vendored `CArgon2` and `GRDB.swift`) and four XcodeGen targets (`project.yml`):

```mermaid
flowchart LR
    CArgon2["CArgon2 (Upstream ref.c)"] --> VaultBase
    VaultBase["VaultBase (Zero-I/O)"] --> VaultCore
    GRDB["GRDB.swift (System libsqlite3)"] --> VaultCore
    VaultCore["VaultCore (GRDB · Crypto · Network · Engine · AutoFill)"] --> VaultSSHAgent["VaultSSHAgent (macOS · CryptoKit)"]
    VaultCore --> VaultUI["VaultUI (DesignSystem + Store-First UI)"]

    VaultUI --> MacApp["OpenVault (macOS)"]
    VaultSSHAgent --> MacApp
    VaultUI --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultCore --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultUI --> AutoFillAppex
```

| Target | Responsibility |
| --- | --- |
| `CArgon2` | Audited upstream `phc-winner-argon2` reference C (`ref.c`) + pthreads with hardware thread cap and secure error-path cleanup. |
| `VaultBase` | **Strictly zero I/O** (no `Bundle.main`, `UserDefaults`, `FileHandle`, or `URLSession`). `SecretBox` with strict `withLiveBytes` enforcement, `SymmetricCrypto`, `KDF` (PBKDF2/Argon2id with DoS ceilings), RFC 6238 `TOTP` + Steam Guard, lazy-evictable Mozilla PSL + IDNA `DomainNormalizer` (including `iosapp://` and `androidapp://`), software FIDO2/WebAuthn (`CBOR`, `COSEKey`, `CredentialKey`, `Fido2Authenticator`), password/passphrase/username generators, Bitwarden DTOs (`CipherResponse`/`CipherRequest`, `PlaintextCipher`), and the unified zero-secret `VaultItemIndex`. |
| `VaultCore` | Single-account GRDB `VaultDatabase` (`openvault-v9.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, `busyMode = .timeout(5.0)`, explicit `closeConnection()`), shared Data Protection `KeychainStore` (offloading `SecItem*` IPC off Swift's cooperative pool), pure `nonisolated` `VaultCrypto`, streaming mid-cancel `HTTPTransport`, single-epoch `AuthMiddleware`, consolidated `BitwardenAPIClient`, single-entry serialized `VaultEngine` (with FIFO serial barrier and pre-sync revision check), direct-network `AutoFillEngine`, and minimal write-only X25519 `HeadlessEventQueue`. |
| `VaultSSHAgent` | Pure Apple CryptoKit in-process macOS SSH Agent (`Ed25519` + `ECDSA` P-256/P-384/P-521 only, zero BigInt/RSA). Serves `~/.openvault/agent.sock` with `LOCAL_PEERTOKEN` peer checks, monotonic `session-bind@openssh.com`, destination-scoped approval cache, and isolated ephemeral Keychain biometric unwrap when locked. |
| `VaultUI` | Merged OS 26 DesignSystem tokens/components + true Store-First `@MainActor @Observable VaultStore` owning session phase, projections, filter/sort, single `selectedCipherIDs` invariant, all CRUD, unified Copy+Toast, error alerts, and the single Master Password Reprompt pipeline. |

---

## 2. Shared App Group SQLite Schema (`VaultDatabase`, V9)

Single database (`openvault-v9.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, excluded from iCloud backup):

| Table | Purpose | Security |
| --- | --- | --- |
| `account` | Singleton personal account metadata (`KdfParameters`, `protectedUserKey`, `lastSyncDate`, `lastRevisionDate`, `sessionID`) | Server-wrapped `EncString` user key; OAuth refresh tokens, 2FA remembered-device tokens, and Homelab custom HTTP headers live strictly in shared Data Protection Keychain |
| `preferences` | Singleton `CorePolicySnapshot` JSON | Non-secret policy |
| `ciphers` | Personal E2EE `CipherResponse` JSON keyed by `id` | Bitwarden E2EE `EncString` verbatim |
| `folders` | Personal E2EE `FolderResponse` keyed by `id` | Bitwarden E2EE `EncString` verbatim |
| `item_index` | Unified per-cipher AES-256-GCM sealed zero-secret `VaultItemIndex` (`kind_flags` bitmask) | Sealed under `HKDF(UserKey, "OpenVault.ItemIndex.v9")`; atomically updated alongside `ciphers` |
| `local_state` | Singleton bounded `recentUse` (max 500, pruned on sync), encrypted `generatorHistory`, cached SSH public key identities | Generator history entries are E2EE `EncString` under `UserKey` |
| `headless_events` | Minimal queue strictly for Safari's two non-UI callbacks (`SupportsConditionalPasskeyRegistration` and `SupportsCredentialUpdate`) | Sealed **write-only** via ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM to the published public key; drained on unlock/foreground |

---

## 3. Security Boundaries (`Scripts/verify-security-boundaries.sh`)

1. **Single approved external SwiftPM dependency:** strictly `GRDB.swift` (zero `swift-syntax`, zero `SQLCipher`).
2. **Honest macOS direct-distribution model:** `OpenVault.app` runs with Hardened Runtime (`ENABLE_HARDENED_RUNTIME=YES`), unsandboxed to bind `~/.openvault/agent.sock` directly without temporary sandbox exceptions. Zero temporary sandbox exceptions and zero `disable-library-validation` across all targets.
3. **Sandboxed direct-network AutoFill extension:** macOS `OpenVaultAutoFill.appex` runs inside App Sandbox (`com.apple.security.app-sandbox = true`) with `com.apple.security.network.client = true` for direct online Vaultwarden commits (`network.server` forbidden). AutoFill never links or imports `VaultSSHAgent`.
4. **Zero plaintext secrets in SQLite:** OAuth refresh tokens, 2FA remembered-device tokens, Homelab custom HTTP headers, and biometric SE-wrapped keys live strictly in Data Protection Keychain.
5. **Deterministic iOS `0xdead10cc` prevention:** On background entry and `protectedDataWillBecomeUnavailableNotification`, `IOSCompositionRoot` stops the timeout watchdog, pauses `VaultEngine` background sync, runs any `.immediately` lock, suspends `VaultStore`'s event stream, and closes the GRDB SQLite handle inside an expiration-guarded `UIApplication.beginBackgroundTask`.
6. **Master Password Reprompt enforcement:** Enforced across cipher detail, password copy, live TOTP `CodesScreen`, menu-bar popover (zero hover leak), soft delete, permanent delete, clone, and edits — all funneled through `VaultStore.runWithRepromptIfNeeded`.

Historical architecture blueprints (V4–V8) are preserved under `docs/archive/`.
