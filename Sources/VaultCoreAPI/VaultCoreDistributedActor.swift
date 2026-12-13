import Distributed
import Foundation
import VaultProtocol

/// Distributed actor exposing the complete `VaultCoreServicing` RPC surface (excluding push `events()`)
/// over `XPCDistributedActorSystem` with compact binary `XPCBinaryCodec` serialization.
public distributed actor VaultCoreDistributedActor {
    public typealias ActorSystem = XPCDistributedActorSystem

    private let service: any VaultCoreServicing

    /// Server-side initializer hosting a local `VaultCoreServicing` implementation (e.g. `VaultContainer`).
    public init(
        service: any VaultCoreServicing,
        actorSystem: XPCDistributedActorSystem
    ) {
        self.service = service
        self.actorSystem = actorSystem
    }

    // MARK: - Accounts

    public distributed func accounts() async throws -> [AccountInfo] {
        try await service.accounts()
    }

    public distributed func activeAccount() async throws -> AccountInfo? {
        try await service.activeAccount()
    }

    public distributed func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        try await service.switchActiveAccount(accountID: accountID)
    }

    // MARK: - Auth & Unlock

    public distributed func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await service.signIn(request)
    }

    public distributed func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    ) async throws {
        try await service.sendTwoFactorEmailCode(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            password: password
        )
    }

    public distributed func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws {
        try await service.requestPasswordHint(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email
        )
    }

    public distributed func unlockWithMasterPassword(
        accountID: String,
        password: String
    ) async throws -> AccountInfo {
        try await service.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    public distributed func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo {
        try await service.unlockWithBiometrics(
            accountID: accountID,
            reason: reason,
            externalizedContext: externalizedContext
        )
    }

    public distributed func enableBiometricUnlock(accountID: String) async throws {
        try await service.enableBiometricUnlock(accountID: accountID)
    }

    public distributed func disableBiometricUnlock(accountID: String) async throws {
        try await service.disableBiometricUnlock(accountID: accountID)
    }

    public distributed func lock(accountID: String) async -> LockResult {
        await service.lock(accountID: accountID)
    }

    public distributed func lockAll() async -> LockResult {
        await service.lockAll()
    }

    public distributed func signOut(accountID: String) async throws {
        try await service.signOut(accountID: accountID)
    }

    // MARK: - Summary-First Vault & Unified Search

    public distributed func vaultSnapshot(
        accountID: String,
        scope: VaultScope
    ) async throws -> VaultSnapshot {
        try await service.vaultSnapshot(accountID: accountID, scope: scope)
    }

    public distributed func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    ) async throws -> [CipherSummary] {
        try await service.searchSummaries(
            accountID: accountID,
            query: query,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID
        )
    }

    // MARK: - Redacted JIT Detail & Cipher Mutations

    public distributed func cipherDetail(
        accountID: String,
        cipherID: String
    ) async throws -> CipherDetailView {
        try await service.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    public distributed func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        try await service.cipherEditDraft(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    public distributed func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        try await service.revealSecret(
            accountID: accountID,
            cipherID: cipherID,
            field: field,
            repromptPassword: repromptPassword
        )
    }

    public distributed func totpCode(
        accountID: String,
        cipherID: String,
        at date: Date
    ) async throws -> TOTPCodeSnapshot {
        try await service.totpCode(accountID: accountID, cipherID: cipherID, at: date)
    }

    public distributed func activeTOTPCodes(
        accountID: String,
        at date: Date
    ) async throws -> [TOTPCodeSnapshot] {
        try await service.activeTOTPCodes(accountID: accountID, at: date)
    }

    public distributed func createCipher(
        accountID: String,
        draft: CipherCreateInput
    ) async throws -> CipherSummary {
        try await service.createCipher(accountID: accountID, draft: draft)
    }

    public distributed func patchCipher(
        accountID: String,
        patch: CipherPatch
    ) async throws -> CipherSummary {
        try await service.patchCipher(accountID: accountID, patch: patch)
    }

    public distributed func trashCipher(accountID: String, cipherID: String) async throws {
        try await service.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    public distributed func restoreCipher(accountID: String, cipherID: String) async throws {
        try await service.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    public distributed func archiveCipher(accountID: String, cipherID: String) async throws {
        try await service.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public distributed func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await service.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public distributed func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await service.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    public distributed func emptyTrash(accountID: String) async throws -> Int {
        try await service.emptyTrash(accountID: accountID)
    }

    public distributed func recordUse(
        accountID: String,
        cipherID: String,
        context: String
    ) async throws {
        try await service.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    // MARK: - Folders

    public distributed func createFolder(
        accountID: String,
        name: String
    ) async throws -> FolderSummary {
        try await service.createFolder(accountID: accountID, name: name)
    }

    public distributed func renameFolder(
        accountID: String,
        folderID: String,
        name: String
    ) async throws -> FolderSummary {
        try await service.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    public distributed func deleteFolder(accountID: String, folderID: String) async throws {
        try await service.deleteFolder(accountID: accountID, folderID: folderID)
    }

    // MARK: - Sync & Outbox

    public distributed func sync(
        accountID: String,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        try await service.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    public distributed func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        try await service.pendingOutbox(accountID: accountID)
    }

    public distributed func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        try await service.resolveOutboxIssue(
            accountID: accountID,
            outboxID: outboxID,
            action: action
        )
    }

    public distributed func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await service.drainPasskeyHandoffs(accountID: accountID)
    }

    // MARK: - Sends

    public distributed func listSends(accountID: String) async throws -> [PlaintextSend] {
        try await service.listSends(accountID: accountID)
    }

    /// Creates a Bitwarden Send.
    ///
    /// C-2 security invariant: never accepts a client-supplied file path over XPC. File Sends
    /// (or any request carrying `originalFileName`) MUST arrive with a server-staged `FileHandle`
    /// bound to `XPCServerContext.stagedFileURL`.
    public distributed func createSend(
        accountID: String,
        draft: SendDraftInput,
        originalFileName: String?
    ) async throws -> PlaintextSend {
        let stagedURL = XPCServerContext.stagedFileURL
        if draft.type == .file || originalFileName != nil {
            guard let stagedURL else {
                throw VaultCoreError.invalidInput("File Send over XPC requires a transferred FileHandle.")
            }
            var adjustedDraft = draft
            let trimmedName = adjustedDraft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if (trimmedName?.isEmpty ?? true),
               let originalFileName,
               !originalFileName.isEmpty {
                adjustedDraft.fileName = originalFileName
            }
            return try await service.createSend(
                accountID: accountID,
                draft: adjustedDraft,
                fileURL: stagedURL
            )
        }
        return try await service.createSend(
            accountID: accountID,
            draft: draft,
            fileURL: nil
        )
    }

    public distributed func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await service.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }

    public distributed func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await service.removeSendPassword(accountID: accountID, sendID: sendID)
    }

    public distributed func deleteSend(accountID: String, sendID: String) async throws {
        try await service.deleteSend(accountID: accountID, sendID: sendID)
    }

    // MARK: - Transfer, Audit & Security Tools

    public distributed func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let effectiveData: Data
        if data.isEmpty, let stagedURL = XPCServerContext.stagedFileURL {
            do {
                effectiveData = try Data(contentsOf: stagedURL)
            } catch {
                throw VaultCoreError.storage(
                    "Unable to read staged import file: \(LogRedaction.redact(error.localizedDescription))"
                )
            }
        } else {
            effectiveData = data
        }

        return try await service.importVault(
            accountID: accountID,
            data: effectiveData,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID
        )
    }

    public distributed func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        try await service.exportVault(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword
        )
    }

    public distributed func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await service.healthReport(accountID: accountID)
    }

    public distributed func upgradeLegacyCipherKeys(
        accountID: String
    ) async throws -> CipherKeyUpgradeSummary {
        try await service.upgradeLegacyCipherKeys(accountID: accountID)
    }

    public distributed func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await service.generatorHistory(accountID: accountID)
    }

    public distributed func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await service.recordGeneratedSecret(accountID: accountID, value: value)
    }

    public distributed func clearGeneratorHistory(accountID: String) async throws {
        try await service.clearGeneratorHistory(accountID: accountID)
    }

    public distributed func setAutoFillIndependentBiometric(
        _ enabled: Bool,
        accountID: String?
    ) async throws {
        try await service.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }

    public distributed func corePolicyPreferences() async throws -> CorePolicySnapshot {
        try await service.corePolicyPreferences()
    }

    public distributed func updateCorePolicyPreferences(
        _ patch: CorePolicyPatch
    ) async throws -> CorePolicySnapshot {
        try await service.updateCorePolicyPreferences(patch)
    }

    // MARK: - SSH Agent & Bridge Signing

    public distributed func sshAgentStatus() async -> SSHAgentStatus {
        await service.sshAgentStatus()
    }

    public distributed func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await service.setSSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath
        )
    }

    public distributed func signSSHBridgeRequest(
        _ request: SSHBridgeSignRequest
    ) async throws -> SSHBridgeSignResponse {
        try await service.signSSHBridgeRequest(request)
    }
}
