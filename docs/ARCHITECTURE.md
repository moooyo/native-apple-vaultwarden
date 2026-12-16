# OpenVault Architecture (V7)

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0** with **zero third-party SwiftPM dependencies**.

V7 streamlines the client around personal single-account workflows: an **online-first host runtime** with lightweight `/api/accounts/revision-date` sync, a hardened shared App Group **system `libsqlite3`** store, a **pure zero-network AutoFill extension** backed by a single encrypted local outbox, a **pure in-process macOS SSH Agent** inside menu-bar-resident `OpenVault.app`, **three-layer canonical cipher models**, and a **Store-first OS 26 SwiftUI** interface.

---

## 1. Module Topology

Seven SwiftPM libraries (plus vendored `CArgon2`) and four XcodeGen targets (`project.yml`):

```mermaid
flowchart LR
    CArgon2["CArgon2 (ARM64 NEON)"] --> VaultPrimitives
    VaultPrimitives["VaultPrimitives (Zero-I/O)"] --> VaultStorage
    VaultPrimitives --> VaultAutoFillEngine
    VaultPrimitives --> VaultCore
    VaultStorage["VaultStorage (libsqlite3)"] --> VaultAutoFillEngine
    VaultStorage --> VaultCore
    VaultStorage --> VaultSSHAgent
    VaultAutoFillEngine --> VaultCore
    VaultCore --> VaultSSHAgent["VaultSSHAgent (macOS)"]
    VaultDesignSystem["VaultDesignSystem (Zero-Dep)"] --> VaultUI
    VaultCore --> VaultUI

    VaultUI --> MacApp["OpenVault (macOS)"]
    VaultSSHAgent --> MacApp
    VaultUI --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultDesignSystem --> AutoFillAppex
```

| Target | Responsibility |
| --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` with ARM64 NEON SIMD `fill_block`, hardware thread cap (`sysconf(_SC_NPROCESSORS_ONLN)`), and stack-hoisted wiped fill scratch. Dead string-encoding files excluded. |
| `VaultPrimitives` | **Strictly zero I/O** (no `Bundle.main`, `UserDefaults`, or `FileHandle`). Cryptography (`SecretBox` / `ErasableBuffer`, `SymmetricCrypto` with `Span` and direct `SecretBox` decryption, `KDF`, `Base64Codec`, `TOTP`), bundled Mozilla PSL + ICU UTS #46 IDNA, `DomainNormalizer`, FIDO2/WebAuthn (`CBOR`, `COSEKey`, `CredentialKey`, `Fido2Authenticator`), password/passphrase/username generators, and canonical three-layer Bitwarden models (`CipherResponse`/`CipherRequest` -> `PlaintextCipher` with `CipherBody` enum -> `CipherSummary`). |
| `VaultStorage` | Zero-dependency Swift actor (`VaultSQLiteStore`) wrapping Apple's system `libsqlite3` in the shared App Group container (`openvault.sqlite3`, `0o600`, `PRAGMA journal_mode=DELETE` on initial schema creation). Features prepared-statement caching, read-only open fast path upgrading on write, atomic `BEGIN IMMEDIATE` mutations, `ON CONFLICT DO UPDATE` display-index upserts, and explicit `closeConnection()` on lock and iOS background transitions to prevent `0xdead10cc`. |
| `VaultAutoFillEngine` | Pure zero-network AutoFill runtime (`VaultKeyring`, `VaultReader`, `AutoFillDisplayIndex`, `AutoFillOutboxEventStore`, `ConditionalPasskeyUpgradeTicketStore`, `KeychainBridge` with off-pool Keychain IPC and non-destructive Secure Enclave rotation). Never depends on `VaultCore`, `VaultUI`, or networking. |
| `VaultCore` | Single-account online-first `VaultSession`, `UnlockedVaultScope` (periodic revision-date sync and background outbox drain bound to one unlock generation), generation-fenced `AuthMiddleware`, streaming byte-capped `HTTPTransport` with Homelab custom headers and external-host allowlist, single-flight AutoFill outbox drainer with dead-lettering, O(1) single-cipher `display_index` refresh, `VaultSyncService` (coalesced by `(accountID, generation)` with incomplete-sync fail-closed guard), and `SystemCredentialIdentityPublisher`. |
| `VaultSSHAgent` | Pure in-process macOS SSH Agent hosted inside menu-bar-resident `OpenVault.app`. Serves `~/.openvault/agent.sock` via non-blocking `DispatchSource` I/O, Ed25519 + ECDSA + RSA (RFC 8332 `rsa-sha2-256`/`512`), `session-bind@openssh.com`, RFC 4252 `SSH_MSG_USERAUTH_REQUEST` / `SSHSIG` destination parsing, per-`(peer, destination, key)` approval cache, 30s approval deadline, Touch ID + clamshell login-password fallback, and synchronous relock before returning `.signResponse`. |
| `VaultDesignSystem` | Zero-dependency OS 26 SwiftUI tokens & components (`ConcentricRectangle`, `.glassEffect`, `GlassEffectContainer`, semantic macOS/iOS colors, Dynamic Type). |
| `VaultUI` | Store-first `@MainActor @Observable VaultStore` owning session phase, projections, sync, and AutoFill queue status, paired with cross-platform SwiftUI screens (including store-direct `CodesScreen` and `SyncStatusScreen`) and stateful form/auth editors (`LoginViewModel`, `ItemEditViewModel`, `SettingsViewModel`, `GeneratorViewModel`). |

---

## 2. Shared App Group SQLite Schema (`VaultStorage`)

Single database (`openvault.sqlite3`, `0o600`, excluded from iCloud backup):

| Table | Purpose | Encryption / Security |
| --- | --- | --- |
| `accounts` | Single personal account metadata (`KdfParameters`, `protectedUserKey`, `lastSyncDate`, `sessionID`) | Server-wrapped `EncString` user key; OAuth/2FA/Homelab secrets live strictly in host-private Keychain |
| `preferences` | Global `CorePolicySnapshot` JSON | Non-secret policy |
| `ciphers` | `(account_id, cipher_id, type, folder_id, revision, deleted_at, archived_at, enc_json)` | Bitwarden E2EE `EncString` JSON verbatim |
| `folders` | `(account_id, folder_id, revision, enc_name)` | Bitwarden E2EE `EncString` |
| `local_state` | Recent use timestamps, encrypted generator history, passkey import receipts, cached SSH public key records | Generator history entries are E2EE `EncString` under `UserKey` |
| `display_index` + `display_index_tokens` | Per-cipher AES-256-GCM sealed non-secret display metadata + keyed HMAC lookup tokens | Sealed under `HKDF(UserKey)`; O(1) AutoFill resolution within extension memory budget |
| `outbox_mutations` | Unified AutoFill local queue (`entity_type = 'cipher'` and `'autofill_event'`) | AES-256-GCM sealed payloads (`HKDF(UserKey)` for interactive cipher commits; shared Keychain event key for non-UI AutoFill events); drained single-flight by the host app |

---

## 3. Security Boundaries (`Scripts/verify-security-boundaries.sh`)

1. **Zero third-party SwiftPM dependencies** (`Package.swift` dependency list empty).
2. **Zero temporary sandbox exceptions and zero `disable-library-validation`** across all entitlements; Hardened Runtime enabled on macOS host and `OpenVaultAutoFill.appex`.
3. **Pure zero-network AutoFill extensions:** Both `com.apple.security.network.client` and `com.apple.security.network.server` are forbidden on macOS and iOS AutoFill entitlements and live signed `.appex` bundles. `VaultAutoFillEngine` never imports `VaultCore` or `VaultUI`, and AutoFill never receives OAuth access tokens.
4. **Strict Keychain separation:** OAuth refresh tokens, 2FA remembered-device tokens, and Homelab custom HTTP header secrets live strictly in host-private Keychain and are never persisted in SQLite.
5. **Zero plaintext secrets in SQLite:** `ciphers` and `folders` store Bitwarden E2EE `EncString` verbatim; `display_index`, `outbox_mutations`, and `generatorHistory` are encrypted at rest.
6. **Zero legacy background helpers or Spotlight bridges:** Standalone `OpenVaultSSHAgent.app`, `dev.moooyo.openvault.ssh-agent.plist`, `AutoFillDirectUploader.swift`, and `OpenVaultAppIntents.swift` are statically forbidden.

Historical architecture blueprints (V4, V5, V6) are preserved under `docs/archive/`.
