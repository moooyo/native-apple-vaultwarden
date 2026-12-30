# OpenVault Architecture

OpenVault is a native Swift 6.2 personal client for self-hosted Vaultwarden servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**, built around **4 SwiftPM libraries** (9 total SwiftPM targets) and a single external infrastructure dependency ([GRDB.swift](https://github.com/groue/GRDB.swift) over Apple's system `libsqlite3`).

---

## 1. Module Topology

Four SwiftPM libraries (plus vendored `CArgon2` and `GRDB.swift`), 4 consolidated test targets (`VaultBaseTests`, `VaultCoreTests`, `VaultSSHAgentTests`, `VaultUITests`), and 4 XcodeGen targets (`project.yml`):

```mermaid
flowchart LR
    CArgon2["CArgon2 (Upstream ref.c)"] --> VaultBase
    VaultBase["VaultBase (Zero-I/O)"] --> VaultCore
    GRDB["GRDB.swift (System libsqlite3)"] --> VaultCore
    VaultCore["VaultCore (3-Table GRDB · Crypto · Network · Unified VaultEngine)"] --> VaultSSHAgent["VaultSSHAgent (macOS · CryptoKit)"]
    VaultCore --> VaultUI["VaultUI (DesignSystem · Store-First UI · Unified Localization)"]

    VaultUI --> MacApp["OpenVault (macOS)"]
    VaultSSHAgent --> MacApp
    VaultUI --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultCore --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultUI --> AutoFillAppex
```

| Target | Responsibility |
| --- | --- |
| `CArgon2` | Audited upstream `phc-winner-argon2` reference C (`ref.c`) + pthreads with hardware thread cap and secure error-path cleanup. |
| `VaultBase` | **Strictly zero I/O** (no `Bundle.main`, `UserDefaults`, `FileHandle`, or `URLSession`). `SecretBox` (`memset_s`), zero-copy `SymmetricCrypto`, `KDF` (PBKDF2/Argon2id with DoS ceilings), RFC 6238 `TOTP` + Steam Guard, lazy-evictable Mozilla PSL + IDNA `DomainNormalizer` (including `iosapp://` and `androidapp://`), software FIDO2/WebAuthn (`CBOR` encoder, `COSEKey`, `CredentialKey`, `Fido2Authenticator`), password/passphrase/username generators, generic Bitwarden sub-payload models (`CardPayload<Field>`, `IdentityPayload<Field>`, `SshKeyPayload<Field>`, `Fido2CredentialPayload<Field>`, `FieldPayload<Field>`, `PasswordHistoryPayload<Field>`) with non-`Codable` `PlaintextCipher`, and `VaultItemIndex`. |
| `VaultCore` | Single-account 3-table GRDB `VaultDatabase` (`openvault.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, `busyMode = .timeout(5.0)`, `local_rev` cross-process mutation counter, explicit `closeConnection()`), stateless `Sendable` Data Protection `KeychainStore` (offloading `SecItem*` IPC off Swift's cooperative pool, cancellation-aware `LAContext` unwrap), `VaultCrypto` (offloaded bulk indexing + `SecretBox` SSH private-key decryption), single-origin `ServerEnvironment` (with Homelab / Cloudflare custom HTTP headers in Keychain), redirect-blocking incrementally-capped `HTTPTransport`, consolidated `BitwardenAPIClient` with single-flight `TokenCache`, and unified `VaultEngine` serving both host apps (`.app` mode) and AutoFill (`.autoFill` mode). |
| `VaultSSHAgent` | Pure Apple CryptoKit in-process macOS SSH Agent (`Ed25519` + `ECDSA` P-256/P-384/P-521). `SSHAgentServer` holds a weak reference to `VaultEngine`, serves `~/.openvault/agent.sock` with `LOCAL_PEERTOKEN` peer checks, indexes SSH public keys without decrypting private keys, parses private-key PEM directly from `SecretBox` bytes without ARC `String` exposure, returns `SSH_AGENT_EXTENSION_FAILURE` (28) for unsupported extensions, and performs Touch ID presence + ephemeral Keychain biometric unwrap when locked. |
| `VaultUI` | OS 26 DesignSystem tokens/components, unified `#if os` `VaultClipboard`, `VaultSessionRouterView`, single shared `Localizable.xcstrings` (`Bundle.vaultUI`) serving macOS, iOS, and AutoFill, and Store-First `@MainActor @Observable VaultStore` driven by `VaultEngine`'s single `VaultEvent` stream with pure value `VaultQuery` filtering, O(1) lookup caches, CRUD, unified Copy+Toast, error alerts, and Master Password Reprompt. |

---

## 2. Shared App Group SQLite Schema (`VaultDatabase`)

Single database (`openvault.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, excluded from iCloud backup):

| Table | Purpose | Security |
| --- | --- | --- |
| `kv` | Singleton JSON blobs keyed by name (`account`, `policy`, `local_state`, `local_rev`) | Server-wrapped `EncString` user key; OAuth refresh tokens, 2FA remembered-device tokens, and Homelab custom HTTP headers live strictly in shared Data Protection Keychain; generator history entries are E2EE `EncString` under `UserKey`; `local_rev` enables O(1) cross-process staleness detection between AutoFill and host apps |
| `ciphers` | Personal E2EE `CipherResponse` JSON keyed by `id` with indexed metadata columns (`type`, `folder_id`, `is_active`, `reprompt`, `has_passkeys`) for fast AutoFill queries and folder deletion | Bitwarden E2EE `EncString` verbatim |
| `folders` | Personal E2EE `FolderResponse` keyed by `id` | Bitwarden E2EE `EncString` verbatim |

---

## 3. Security Boundaries (`Scripts/verify-security-boundaries.sh`)

1. **Single approved external SwiftPM dependency:** strictly `GRDB.swift` (zero `swift-syntax`, zero `SQLCipher`).
2. **macOS direct-distribution model:** `OpenVault.app` runs with Hardened Runtime (`ENABLE_HARDENED_RUNTIME=YES`), unsandboxed to bind `~/.openvault/agent.sock` directly without temporary sandbox exceptions, and holds `com.apple.security.automation.apple-events` for on-demand active browser tab URL detection in the menu bar popover (no background polling, per-browser Automation TCC consent). Zero temporary sandbox exceptions and zero `disable-library-validation` across all targets.
3. **Sandboxed direct-network AutoFill extension:** macOS `OpenVaultAutoFill.appex` runs inside App Sandbox (`com.apple.security.app-sandbox = true`) with `com.apple.security.network.client = true` for direct online Vaultwarden commits (`network.server` forbidden). AutoFill runs unified `VaultEngine(mode: .autoFill)` and never links or imports `VaultSSHAgent`. When the host app is unlocked, AutoFill reuses the active host session silently without a second unlock prompt via a pure in-memory App Group Unix-domain socket (`af.sock`, authenticated with kernel `LOCAL_PEERTOKEN` + `SecCodeCheckValidity`) on macOS, or a boot-time and monotonic-timeout bounded shared Data Protection Keychain session (`WhenUnlockedThisDeviceOnly`, disabled under `.immediately`) on iOS/iPadOS.
4. **Zero plaintext secrets in SQLite:** OAuth refresh tokens, 2FA remembered-device tokens, Homelab custom HTTP headers, and biometric SE-wrapped keys live strictly in Data Protection Keychain. `PlaintextCipher` is structurally non-`Codable`.
5. **Deterministic iOS `0xdead10cc` prevention:** On background entry and `protectedDataWillBecomeUnavailableNotification`, `IOSCompositionRoot` stops the timeout watchdog, pauses `VaultEngine` background sync, runs any `.immediately` lock, suspends `VaultStore`'s event stream, and closes the GRDB SQLite handle inside an expiration-guarded `UIApplication.beginBackgroundTask`.
6. **Master Password Reprompt enforcement:** Enforced across cipher detail, password copy, live TOTP `CodesScreen`, menu-bar popover (zero hover leak), soft delete, permanent delete, clone, and edits — all funneled through `VaultStore.runWithRepromptIfNeeded`. Reprompt-protected items are excluded from OS QuickType credential publishing.
