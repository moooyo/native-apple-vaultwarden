# OpenVault Architecture

OpenVault is a native Swift 6.2 client for self-hosted Vaultwarden and Bitwarden-compatible servers across macOS, iOS, and iPadOS.

## Core Design Principles

1. **Keys never leave the security boundary**: Secret material is represented with non-copyable (`~Copyable`) zeroing buffers (`SecretBox`) and managed inside a single multi-account `VaultKeyring` actor. On macOS, `VaultKeyring`, SQLCipher, sync, and `SSHAgentCore` run inside an embedded XPC service (`OpenVaultCore.xpc`); locking tears down the XPC instance so the OS reclaims all process pages.
2. **Summary-first, just-in-time decryption**: Vault lists and search operate strictly on lightweight `CipherSummary` metadata (titles, usernames, domains, folders, flags) without decrypting passwords, notes, or private keys into UI memory. Secrets are decrypted on demand for reveal, copy, TOTP generation, AutoFill, or SSH signing.
3. **Blind-indexed O(1) AutoFill**: During sync and local writes, `VaultStorage` maintains HKDF-scoped truncated HMAC-SHA256 blind indexes (`cipher_blind_index`) over normalized domains, WebAuthn relying parties, and credential IDs. `VaultReader` serves AutoFill and passkey `excludeCredentials` checks in O(1) without storing plaintext domains at rest or capping scans at 200 items.
4. **Full architecture with dual export profiles**: Every subsystem implements the complete Bitwarden/Vaultwarden protocol surface (PBKDF2 + Argon2id, organizations/collections, attachments, Send, SignalR push + revision polling, multi-account, WebAuthn L3, SSH agent). Signing and platform packaging differences are isolated strictly to the outer composition root via two export profiles:
   - `local` (no Apple Developer account required): ad-hoc or local self-signed macOS app + `OpenVaultCore.xpc`, Login Keychain DB key, local Secure Enclave biometric envelope, no embedded macOS AutoFill extension.
   - `signed` (Apple Developer Team ID): Data Protection Keychain, shared App Group container, embedded macOS/iOS `OpenVaultAutoFill.appex` with incremental `ASCredentialIdentityStore` publishing and WebAuthn security-key support.

## Layered Dependency Graph

- **L0 (`CArgon2`, `VaultCrypto`, `VaultGenerators`, `VaultProtocol`, `VaultFido2`)**: Pure cryptographic primitives (`~Copyable` buffers, PBKDF2, RFC 9106 Argon2id, AES-256-CBC + HMAC-SHA256, RSA-2048 OAEP, HKDF blind indexes), generators/TOTP, canonical wire + storage schemas (single source of truth), and WebAuthn L3 (`BE`/`BS`/`ED`, ES256/EdDSA/RS256).
- **L1 (`VaultKeyring`, `VaultStorage`, `VaultSecurityBridge`, `VaultReader`)**: Unified multi-account key hierarchy with batch decryption and `AsyncStream` lock events; modular SQLCipher storage with `PRAGMA user_version` migrations, read-only pool mode, and explicit background suspension; unified `KeychainBackend` + lock-free AutoFill lease + quarantined `PasskeyRegistrationHandoff`; least-privilege `VaultReader` for the AutoFill extension.
- **L2 (`VaultNetwork`, `VaultSync`, `VaultTransfer`, `VaultAudit`, `SSHAgentCore`, `VaultCore`)**: Ephemeral-only HTTP transport with centralized `AuthMiddleware` (proactive refresh + single-flight 401 retry + ABA lease fencing) and `SignalRClient`; single-transaction sync with non-idempotent create reconciliation and incremental AutoFill diffing; pure SwiftPM import/export, local password health audit, and `audit_token_t`-authenticated SSH agent; unified `VaultCore` facade and XPC wire DTOs.
- **L3 (`VaultDesignSystem`, `VaultViewModels`, `VaultSharedUI`)**: Business-agnostic Liquid Glass design tokens, `@MainActor @Observable` view models for every screen, and modular SwiftUI views backed by injected `PlatformBridge` protocols and `.xcstrings` localization.
- **L4 (`App/macOS`, `App/iOS`, `App/AutoFill`, `Config/`)**: Thin platform shells, `OpenVaultCore.xpc`, `OpenVaultAutoFill.appex`, and dual-profile XcodeGen specs (`profile.local.yml` and `profile.signed.yml`).
