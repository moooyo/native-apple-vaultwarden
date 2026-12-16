# OpenVault Architecture (V6)

OpenVault is a native Swift 6.2 personal Vaultwarden / Bitwarden-compatible client for **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0** with **zero third-party SwiftPM dependencies**.

It combines a **single-active personal vault** host runtime, a shared App Group **system `libsqlite3`** store with atomic **offline Outbox**, real-time **Vaultwarden SignalR WebSocket** sync, a **Hybrid SQLite AutoFill** extension, a standalone **`SMAppService` macOS SSH Agent** helper (`OpenVaultSSHAgent.app`), and **OS 26 native Liquid Glass UI + `AppIntents`**.

---

## 1. Module Topology

Seven SwiftPM libraries (plus vendored `CArgon2`) and five XcodeGen targets (`project.yml`):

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
    VaultSSHAgent --> SSHHelper["OpenVaultSSHAgent.app (SMAppService)"]
    VaultUI --> IOSApp["OpenVault-iOS (iOS / iPadOS)"]
    VaultAutoFillEngine --> AutoFillAppex["OpenVaultAutoFill.appex"]
    VaultDesignSystem --> AutoFillAppex
```

| Target | Responsibility |
| --- | --- |
| `CArgon2` | Vendored `phc-winner-argon2` with ARM64 NEON SIMD `fill_block`, hardware thread cap (`sysconf(_SC_NPROCESSORS_ONLN)`). |
| `VaultPrimitives` | **Strictly zero I/O** (no `Bundle.main`, `UserDefaults`, or `FileHandle`). Cryptography (`SecretBox`, `SymmetricCrypto`, `KDF`, `TOTP`, `LoginURIChecksum`), full bundled Mozilla PSL (`public_suffix_list.txt`, 10,609 rules) + ICU UTS #46 IDNA, `DomainNormalizer`, FIDO2/WebAuthn (`CBOR`, `COSEKey`, `CredentialKey`, `Fido2Authenticator`, minimal `ASN1DER`), generators, and canonical Bitwarden wire/domain models. |
| `VaultStorage` | Zero-dependency Swift actor (`VaultSQLiteStore`) wrapping Apple's system `libsqlite3` in the shared App Group container (`openvault.sqlite3`, `0o600`, `PRAGMA journal_mode=DELETE`, explicit `closeConnection()` to prevent iOS `0xdead10cc`, 7 tables: `accounts`, `preferences`, `ciphers`, `folders`, `local_state`, `display_index` + `display_index_tokens`, `outbox_mutations`). |
| `VaultAutoFillEngine` | Hybrid AutoFill runtime (`VaultKeyring`, `VaultReader`, `AutoFillDisplayIndex`, `AutoFillOutboxEventStore`, `AutoFillDirectUploader`, `ConditionalPasskeyUpgradeTicketStore`, `KeychainBridge` with off-pool Keychain IPC and non-destructive Secure Enclave key rotation). Never depends on `VaultCore` or `VaultUI`. |
| `VaultCore` | Single-active `VaultSession`, `UnlockedVaultScope` (binding periodic sync, SignalR `/notifications/hub` WebSocket, and `NWPathMonitor` connectivity auto-drain to one unlock generation), chunked streaming `HTTPTransport` with Homelab CA/SPKI/mTLS & LAN allowlist, single-flight `AuthMiddleware`, offline Outbox with automatic Conflict-Copy recovery on HTTP 400/409, `VaultSyncService`, and `SystemCredentialIdentityPublisher`. |
| `VaultSSHAgent` + `OpenVaultSSHAgent.app` | Standalone macOS background helper embedded at `Contents/Helpers/OpenVaultSSHAgent.app` and registered via `SMAppService.agent`. Serves `~/.openvault/agent.sock` with non-blocking `DispatchSource` I/O and instant `shutdown(fd, SHUT_RDWR)` teardown, in-memory public-key cache, JIT single-cipher biometric signing without waking the GUI, Ed25519 + ECDSA + RSA (RFC 8332 `rsa-sha2-256`/`512`), `session-bind@openssh.com`, RFC 4252 `SSH_MSG_USERAUTH_REQUEST` / `SSHSIG` destination parsing, per-`(peer, destination, key)` approval cache, 30s approval deadline, and clamshell login-password fallback. |
| `VaultDesignSystem` | Zero-dependency OS 26 SwiftUI tokens & components (`ConcentricRectangle`, `.glassEffect`, `GlassEffectContainer`, semantic macOS/iOS colors, Dynamic Type). |
| `VaultUI` | Store-first `@MainActor @Observable VaultStore` (owning session phase, projections, sync, offline Outbox, and AutoFill handoff status), cross-platform SwiftUI screens (`ShareLink` for Sends, VisionKit `DataScannerViewController` for iOS QR scanning), and zero-secret OS 26 `AppIntents` + Spotlight `IndexedEntity`. |

---

## 2. Security Boundaries (`Scripts/verify-security-boundaries.sh`)

1. **Zero third-party SwiftPM dependencies** (`Package.swift` dependency list empty).
2. **Zero temporary sandbox exceptions and zero `disable-library-validation`** across all entitlements; Hardened Runtime enabled on macOS host, `OpenVaultSSHAgent.app`, and `OpenVaultAutoFill.appex`.
3. **Strict Keychain separation:** OAuth refresh tokens, 2FA remembered-device tokens, and Homelab custom HTTP header secrets live strictly in host-private Keychain and are never persisted in SQLite. AutoFill direct upload uses only a short-lived scoped access token grant.
4. **Zero plaintext secrets in SQLite:** `ciphers` and `folders` store Bitwarden E2EE `EncString` verbatim; `display_index`, `outbox_mutations`, and `generatorHistory` are AES-256-GCM sealed.
5. **Zero-secret Spotlight / `AppIntents`:** `VaultItemAppEntity` exposes only non-secret display metadata and returns empty results while locked.

For the full V6 design rationale and phase history, see [`docs/ARCHITECTURE_V6.md`](ARCHITECTURE_V6.md).
