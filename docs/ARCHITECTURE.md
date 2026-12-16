# OpenVault Architecture (V8)

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0** with **zero third-party SwiftPM dependencies**.

V8 distills the client around personal self-hosted workflows (while keeping multi-account storage keys intact): an **online-first host runtime** over native `URLSession` with serialized `/api/accounts/revision-date` sync, a durable shared App Group **system `libsqlite3`** store (`PRAGMA synchronous=FULL`, no secondary blind-index token table), a **pure zero-network AutoFill extension** with **write-only X25519 asymmetric non-UI event sealing**, a **blocking per-connection in-process macOS SSH Agent** with constant-time RSA BigInt & `LOCAL_PEERTOKEN` peer checks, **zero-secret host projections**, and a **Store-first OS 26 SwiftUI** interface.

---

## 1. Module Topology

Seven SwiftPM libraries (plus vendored `CArgon2`) and four XcodeGen targets (`project.yml`):

```mermaid
flowchart LR
    CArgon2["CArgon2 (Upstream ref.c)"] --> VaultPrimitives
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
| `CArgon2` | Audited upstream `phc-winner-argon2` reference C (`ref.c`) + pthreads with hardware thread cap (`sysconf(_SC_NPROCESSORS_ONLN)`), zero-initialized instance state, and error-path secure memory cleanup. Dead string-encoding files excluded. |
| `VaultPrimitives` | **Strictly zero I/O** (no `Bundle.main`, `UserDefaults`, or `FileHandle`). Unified lock-protected erasable `SecretBox`, `SymmetricCrypto`, `KDF` (PBKDF2/Argon2id with DoS ceilings), `Base64Codec`, pure RFC 6238 `TOTP` + Steam Guard, bundled Mozilla PSL + ICU UTS #46 IDNA, `DomainNormalizer`, software FIDO2/WebAuthn encoder & signer (`CBOR`, `COSEKey`, `CredentialKey`, `Fido2Authenticator`), password/passphrase/username generators with strict constraint enforcement, and canonical Bitwarden protocol models (`CipherResponse`/`CipherRequest` -> `PlaintextCipher` -> `CipherSummary`). |
| `VaultStorage` | Zero-dependency Swift actor (`VaultSQLiteStore`) wrapping Apple's system `libsqlite3` in the shared App Group container (`openvault.sqlite3`, `0o600`, `PRAGMA journal_mode=DELETE`, `PRAGMA synchronous=FULL`). Features prepared-statement caching, read-only open fast path upgrading on write, atomic `BEGIN IMMEDIATE` mutations, and explicit `closeConnection()` on lock and iOS background transitions to prevent `0xdead10cc`. |
| `VaultAutoFillEngine` | Pure zero-network AutoFill runtime (`VaultKeyring`, `VaultReader`, `AutoFillDisplayIndex` scanning sealed `display_index` rows directly in memory without a blind-index token table, write-only X25519 asymmetric `AutoFillOutboxEventStore` with 24h draft TTL, `ConditionalPasskeyUpgradeTicketStore`, and `KeychainBridge` with non-destructive Secure Enclave rotation). Never depends on `VaultCore`, `VaultUI`, or networking. |
| `VaultCore` | Online-first `VaultSession`, serialized `VaultSyncService` (coalesced by `(accountID, generation)`, canceling prior tasks on `forceFullSync` escalation, and preserving un-drained `offline-*` optimistic ciphers across full syncs), generation-fenced `AuthMiddleware`, native ephemeral `URLSession` `HTTPTransport` (zero cookies, zero cache, redirect blocking, response size caps, Homelab custom headers), zero-secret byte-erased host projections, zero-crypto `toggleFavorite`, constant-memory `AttachmentFileCrypto` streaming, single-flight AutoFill outbox draining, and `SystemCredentialIdentityPublisher`. |
| `VaultSSHAgent` | Pure in-process macOS SSH Agent hosted inside menu-bar-resident `OpenVault.app`. Serves `~/.openvault/agent.sock` (strictly verified `0o700` user-owned directory, inode-verified unlink) via blocking per-connection `DispatchQueue` I/O with safe FD unregister-before-close teardown, `LOCAL_PEERTOKEN` (`audit_token_t`) peer verification, Ed25519 + ECDSA + constant-time RSA (RFC 8332 `rsa-sha2-256`/`512`) with erasable `SSHWireReader` and zero-`String` PEM parsing, bounded monotonic `session-bind@openssh.com`, destination-scoped approval cache, 30s approval deadline, and isolated single-use ephemeral keyrings when signing while locked. |
| `VaultDesignSystem` | Zero-dependency OS 26 SwiftUI tokens & components (`ConcentricRectangle`, `.glassEffect`, semantic macOS/iOS colors, Dynamic Type). |
| `VaultUI` | Store-first `@MainActor @Observable VaultStore` owning session phase, projections, sync, and AutoFill queue status (only refreshing projections when handoffs actually drain), paired with cross-platform SwiftUI screens (shared-timeline `CodesScreen`, unified master-password reprompt including TOTP copy) and stateful form/auth editors. |

---

## 2. Shared App Group SQLite Schema (`VaultStorage`, v2)

Single database (`openvault.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, excluded from iCloud backup):

| Table | Purpose | Encryption / Security |
| --- | --- | --- |
| `accounts` | Account metadata (`KdfParameters`, `protectedUserKey`, `lastSyncDate`, `sessionID`) with multi-account schema keys | Server-wrapped `EncString` user key; OAuth/2FA/Homelab secrets live strictly in host-private Keychain |
| `preferences` | Global `CorePolicySnapshot` JSON | Non-secret policy |
| `ciphers` | `(account_id, cipher_id, ... , enc_json)` | Bitwarden E2EE `EncString` JSON verbatim |
| `folders` | `(account_id, folder_id, revision, enc_name)` | Bitwarden E2EE `EncString` |
| `local_state` | Recent use timestamps, encrypted generator history, passkey import receipts, cached SSH public key records | Generator history entries are E2EE `EncString` under `UserKey` |
| `display_index` | Per-cipher AES-256-GCM sealed non-secret display metadata (filtered by `kind_flags`) | Sealed under `HKDF(UserKey, "OpenVault.DisplayIndex.v1")`; direct in-memory scan takes <5 ms for personal vaults |
| `outbox_mutations` | Unified AutoFill local queue (`entity_type = 'cipher'` and `'autofill_event'`) | Interactive cipher commits sealed under `HKDF(UserKey, "OpenVault.Outbox.v1")`; non-UI AutoFill events sealed **write-only** via ephemeral X25519 ECDH + AES-256-GCM to the account's published public key (decryptable only with an unlocked `VaultKeyring`) |

---

## 3. Security Boundaries (`Scripts/verify-security-boundaries.sh`)

1. **Zero third-party SwiftPM dependencies** (`Package.swift` dependency list empty).
2. **Honest macOS direct-distribution model:** `OpenVault.app` runs with Hardened Runtime (`ENABLE_HARDENED_RUNTIME=YES`), unsandboxed so it can bind `~/.openvault/agent.sock` directly without temporary sandbox exceptions. Zero temporary sandbox exceptions and zero `disable-library-validation` across all targets.
3. **Pure zero-network AutoFill extensions:** macOS `OpenVaultAutoFill.appex` runs inside App Sandbox without `network.client`/`network.server` (OS-enforced); both macOS and iOS AutoFill extensions are statically isolated from `VaultCore`, `VaultSSHAgent`, `VaultUI`, and networking, and never receive OAuth tokens.
4. **Strict Keychain separation:** OAuth refresh tokens, 2FA remembered-device tokens, and Homelab custom HTTP header secrets live strictly in host-private Keychain and are never persisted in SQLite.
5. **Write-only non-UI AutoFill events & zero plaintext secrets in SQLite:** `ciphers` and `folders` store Bitwarden E2EE `EncString` verbatim; `display_index` and `generatorHistory` require unlocked `UserKey`; headless AutoFill events are asymmetrically sealed to an X25519 public key so locked processes cannot decrypt staged passkey private keys or draft passwords.
6. **Zero legacy background helpers or Spotlight bridges:** Standalone `OpenVaultSSHAgent.app`, `dev.moooyo.openvault.ssh-agent.plist`, `AutoFillDirectUploader.swift`, and `OpenVaultAppIntents.swift` are statically forbidden.

Historical architecture blueprints (V4, V5, V6) are preserved under `docs/archive/`.
