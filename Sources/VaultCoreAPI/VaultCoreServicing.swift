import Foundation
import VaultProtocol
import VaultTransfer

/// Full-surface asynchronous vault domain service shared by in-process clients (iOS, unit tests)
/// and remote XPC clients (`OpenVault.app` <-> `OpenVaultCore.xpc` on macOS).
public protocol VaultCoreServicing: Sendable {
    // MARK: - Events & Accounts

    func events() async -> AsyncStream<VaultSessionEvent>
    func accounts() async throws -> [AccountInfo]
    func activeAccount() async throws -> AccountInfo?
    func switchActiveAccount(accountID: String) async throws -> AccountInfo

    // MARK: - Auth & Unlock

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome
    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    ) async throws
    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo
    func unlockWithBiometrics(accountID: String, reason: String, externalizedContext: Data?) async throws -> AccountInfo
    func enableBiometricUnlock(accountID: String) async throws
    func disableBiometricUnlock(accountID: String) async throws
    func lock(accountID: String) async
    func lockAll() async
    func signOut(accountID: String) async throws

    // MARK: - Summary-First Vault & Unified Search

    func vaultSnapshot(accountID: String, scope: VaultScope) async throws -> VaultSnapshot
    func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    ) async throws -> [CipherSummary]

    // MARK: - JIT Single-Item Decryption & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> PlaintextCipher
    func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind) async throws -> String
    func totpCode(accountID: String, cipherID: String, at: Date) async throws -> TOTPCodeSnapshot
    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot]
    func createCipher(accountID: String, draft: PlaintextCipher) async throws -> CipherSummary
    func updateCipher(accountID: String, cipher: PlaintextCipher) async throws -> CipherSummary
    func trashCipher(accountID: String, cipherID: String) async throws
    func restoreCipher(accountID: String, cipherID: String) async throws
    func archiveCipher(accountID: String, cipherID: String) async throws
    func unarchiveCipher(accountID: String, cipherID: String) async throws
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws
    func emptyTrash(accountID: String) async throws -> Int
    func recordUse(accountID: String, cipherID: String, context: String) async throws

    // MARK: - Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary
    func deleteFolder(accountID: String, folderID: String) async throws

    // MARK: - Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome
    func pendingOutbox(accountID: String) async throws -> [OutboxRow]
    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws
    func drainPasskeyHandoffs(accountID: String) async throws -> Int

    // MARK: - Sends

    func listSends(accountID: String) async throws -> [PlaintextSend]
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> PlaintextSend
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend
    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend
    func deleteSend(accountID: String, sendID: String) async throws

    // MARK: - Transfer, Audit & Security Tools

    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportResult
    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload
    func healthReport(accountID: String) async throws -> VaultHealthReport
    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem]
    func recordGeneratedSecret(accountID: String, value: String) async throws
    func clearGeneratorHistory(accountID: String) async throws

    // MARK: - AutoFill, SSH Agent & Lifecycle

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws
    func sshAgentStatus() async -> SSHAgentStatus
    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus
    func suspendForBackground() async throws
    func resumeFromBackground(passphrase: Data) async throws
}

extension VaultCoreServicing {
    public func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        try await unlockWithBiometrics(accountID: accountID, reason: reason, externalizedContext: nil)
    }

    public func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        _ = enabled
        _ = accountID
    }

    public func vaultSnapshot(accountID: String) async throws -> VaultSnapshot {
        try await vaultSnapshot(accountID: accountID, scope: .active)
    }

    public func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope = .active,
        typeFilter: CipherType? = nil,
        folderID: String? = nil
    ) async throws -> [CipherSummary] {
        try await searchSummaries(
            accountID: accountID,
            query: query,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID
        )
    }

    public func totpCode(accountID: String, cipherID: String) async throws -> TOTPCodeSnapshot {
        try await totpCode(accountID: accountID, cipherID: cipherID, at: Date())
    }

    public func activeTOTPCodes(accountID: String) async throws -> [TOTPCodeSnapshot] {
        try await activeTOTPCodes(accountID: accountID, at: Date())
    }

    public func sync(accountID: String) async throws -> SyncOutcome {
        try await sync(accountID: accountID, forceFullSync: false)
    }
}
