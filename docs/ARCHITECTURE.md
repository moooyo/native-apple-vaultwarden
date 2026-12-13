# OpenVault Architecture

OpenVault is a native Swift 6.2 client for self-hosted Vaultwarden and Bitwarden-compatible servers across macOS, iOS, and iPadOS.

> **Target Redesign Specification & Plan**: See [docs/ARCHITECTURE_V3_REDESIGN.md](ARCHITECTURE_V3_REDESIGN.md) for the approved v3 target architecture (`SMAppService` Mach Agent Core, compile-time `@CoreRPC` Swift Macro IPC, SQLCipher FTS5 encrypted search, anti-rollback `.ovsnap v2`, and 6-module convergence) and [docs/ARCHITECTURE_V3_PLAN.md](ARCHITECTURE_V3_PLAN.md) for the detailed Phase 0–4 implementation plan.
>
> **Historical Wave 1 / Option A Specs**: [docs/XPC_TRUST_BOUNDARY_DESIGN.md](XPC_TRUST_BOUNDARY_DESIGN.md) and [docs/SIGNED_ARCHITECTURE_REDESIGN.md](SIGNED_ARCHITECTURE_REDESIGN.md).

## Core Design Principles (Current Implemented Baseline)

1. **Keys never leave the security boundary**: Secret material is represented with non-copyable (`~Copyable`) zeroing buffers (`SecretBox`) and managed inside a single multi-account `VaultKeyring` actor. On macOS, `VaultKeyring`, private SQLCipher storage, sync, and Secure Enclave Touch ID run inside an isolated Core process (`OpenVaultCore.xpc`), while `OpenVault.app` holds zero App Group, zero Keychain, and zero network entitlements.
2. **Summary-first, just-in-time decryption**: Vault lists operate on lightweight `CipherSummary` metadata and redacted boundary projections (`CipherDetailView`, `CipherEditDraft`, `CipherPatch`) without holding bulk decrypted secrets in long-lived UI memory.
3. **One Core, many immutable projections**: Private SQLCipher WAL storage stays exclusively inside `OpenVaultCore.xpc` (macOS) / `OpenVault-iOS` (iOS). AutoFill extensions (`OpenVaultAutoFill.appex`) carry zero SQLCipher and zero network entitlements, reading paged AES-256-GCM `.ovsnap` snapshots (`AutoFillSnapshotStore`) and appending P-256 ECIES write-back events to `AutoFillEventInbox`.
4. **Signed-only distribution with automated boundary guards**: All macOS and iOS targets build from a unified signed XcodeGen spec (`Config/project.yml`) using Data Protection Keychain, App Groups, and code-signed IPC, validated by `Scripts/verify-security-boundaries.sh`.

## Current Layered Dependency Graph (Pre-v3 Convergence)

- **L0 (`CArgon2`, `VaultCrypto`, `VaultGenerators`, `VaultProtocol`, `VaultFido2`)**: Cryptographic primitives (`~Copyable` buffers, PBKDF2, RFC 9106 Argon2id, AES-256-CBC + HMAC-SHA256, RSA-2048 OAEP, compiled Mozilla PSL + HKDF blind indexes), generators/TOTP, canonical wire + redacted boundary schemas, and WebAuthn L3 (`BE`/`BS`/`ED`, ES256/EdDSA/RS256).
- **L1 (`VaultKeyring`, `VaultStorage`, `VaultSecurityBridge`, `VaultReader`)**: Multi-account key hierarchy; private SQLCipher storage with migrations; Data Protection `KeychainBackend`, `AutoFillControlPlane`, `.ovsnap` snapshot store, and ECIES `AutoFillEventInbox`; zero-SQLCipher `VaultReader` for AutoFill extensions.
- **L2 (`VaultNetwork`, `VaultSync`, `VaultTransfer`, `VaultAudit`, `SSHAgentCore`, `VaultCoreAPI`, `VaultCore`)**: Ephemeral HTTP transport, `AuthMiddleware`, `SignalRClient`, single-transaction sync with field-level 3-way merge and `ASCredentialIdentityStore` publishing, import/export, local vault health audit, `SSHAgentCore`, pure-Swift `VaultCoreAPI` contract, and `VaultCore` orchestration.
- **L3 (`VaultDesignSystem`, `VaultViewModels`, `VaultSharedUI`)**: Liquid Glass design tokens, `@MainActor @Observable` view models, and modular SwiftUI views backed by `PlatformBridge`.
- **L4 (`App/macOS`, `App/iOS`, `App/AutoFill`, `Config/`)**: Platform shells, `OpenVaultCore.xpc`, `OpenVaultSSHBridge` (`SMAppService` LaunchAgent), `OpenVaultAutoFill.appex`, and `Config/project.yml`.
