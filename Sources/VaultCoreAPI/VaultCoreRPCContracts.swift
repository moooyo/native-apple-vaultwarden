import Foundation
import VaultPrimitives

// MARK: - Separated @CoreRPC Service Contracts

/// Primary UI-facing RPC contract exported on `core-ui` to `OpenVault.app`.
///
/// Strictly excludes push `events()` (delivered via callback XPC) and `signSSHRequest`
/// (isolated on `CoreSSHService` / `core-ssh` so the UI process can never invoke SSH signing directly).
@CoreRPC(name: "CoreUI", schemaVersion: 1)
public protocol CoreUIService: Sendable {
    // MARK: - Accounts & Session

    @RPCMethod(idempotent: true)
    func accounts() async throws -> [AccountInfo]

    @RPCMethod(idempotent: true)
    func activeAccount() async throws -> AccountInfo?

    func switchActiveAccount(accountID: String) async throws -> AccountInfo

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome

    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws -> PendingDeviceLoginRequest

    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome

    func cancelDeviceLogin(requestID: String) async

    @RPCMethod(idempotent: true)
    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval]

    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws

    @RPCMethod(idempotent: true)
    func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus]

    @RPCMethod(rateLimit: .secretReveal)
    func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup

    @RPCMethod(rateLimit: .secretReveal)
    func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws

    @RPCMethod(rateLimit: .secretReveal)
    func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws

    @RPCMethod(rateLimit: .secretReveal)
    func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode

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

    @RPCMethod(cancellableBiometric: true)
    func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo

    func enableBiometricUnlock(accountID: String) async throws
    func disableBiometricUnlock(accountID: String) async throws

    @discardableResult
    func lock(accountID: String) async -> LockResult

    @discardableResult
    func lockAll() async -> LockResult

    func signOut(accountID: String) async throws

    // MARK: - Summary-First Vault Overview & Paginated Search

    @RPCMethod(idempotent: true)
    func vaultOverview(accountID: String) async throws -> VaultOverview

    @RPCMethod(idempotent: true)
    func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse

    // MARK: - Redacted JIT Detail & Mutations

    @RPCMethod(idempotent: true)
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft

    @RPCMethod(rateLimit: .secretReveal)
    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String

    @RPCMethod(idempotent: true)
    func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot

    @RPCMethod(idempotent: true)
    func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot]

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary
    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary
    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary

    @RPCMethod(rateLimit: .secretReveal)
    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary

    @RPCMethod(rateLimit: .secretReveal)
    func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView
    func trashCipher(accountID: String, cipherID: String) async throws
    func restoreCipher(accountID: String, cipherID: String) async throws
    func archiveCipher(accountID: String, cipherID: String) async throws
    func unarchiveCipher(accountID: String, cipherID: String) async throws
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws
    func emptyTrash(accountID: String) async throws -> Int
    func recordUse(accountID: String, cipherID: String, context: String) async throws

    // MARK: - Cipher Attachments

    /// C-2 security invariant: never accepts a client-supplied file path over XPC.
    /// Attachment uploads MUST arrive with a server-staged `FileHandle` bound to `CoreRPCServerContext.stagedFileURL`.
    @RPCMethod(stagedInputLimit: 100 * 1024 * 1024)
    func uploadAttachment(
        accountID: String,
        cipherID: String,
        originalFileName: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView

    func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment

    func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView

    // MARK: - Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary
    func deleteFolder(accountID: String, folderID: String) async throws

    // MARK: - Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome

    @RPCMethod(idempotent: true)
    func pendingOutbox(accountID: String) async throws -> [OutboxRow]

    func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws

    func drainPasskeyHandoffs(accountID: String) async throws -> Int

    // MARK: - Sends

    @RPCMethod(idempotent: true)
    func listSends(accountID: String) async throws -> [PlaintextSend]

    /// C-2 security invariant: never accepts a client-supplied file path over XPC.
    /// File Sends MUST arrive with a server-staged `FileHandle` bound to `CoreRPCServerContext.stagedFileURL`.
    @RPCMethod(stagedInputLimit: 100 * 1024 * 1024)
    func createSend(
        accountID: String,
        draft: SendDraftInput,
        originalFileName: String?
    ) async throws -> PlaintextSend

    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend
    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend
    func deleteSend(accountID: String, sendID: String) async throws

    // MARK: - Transfer, Audit & Security Tools

    /// Large import payloads stream via an out-of-band `FileHandle` (`data` is empty on the wire
    /// and read from `CoreRPCServerContext.stagedFileURL` on the server).
    @RPCMethod(stagedInputLimit: 100 * 1024 * 1024)
    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary

    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload

    @RPCMethod(idempotent: true)
    func healthReport(accountID: String) async throws -> VaultHealthReport

    @RPCMethod(rateLimit: .secretReveal)
    func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport

    @RPCMethod(rateLimit: .secretReveal)
    func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult

    @RPCMethod(rateLimit: .secretReveal)
    func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult

    @RPCMethod(rateLimit: .secretReveal)
    func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary

    @RPCMethod(idempotent: true)
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem]

    func recordGeneratedSecret(accountID: String, value: String) async throws
    func clearGeneratorHistory(accountID: String) async throws
    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws

    @RPCMethod(idempotent: true)
    func corePolicyPreferences() async throws -> CorePolicySnapshot

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot

    @RPCMethod(idempotent: true)
    func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data?

    // MARK: - SSH Agent Settings (Read/Toggle Only)

    @RPCMethod(idempotent: true)
    func sshAgentStatus() async -> SSHAgentStatus

    func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus
}

/// Dedicated SSH-signing RPC contract exported strictly on `core-ssh` to `OpenVaultSSHBridge`.
@CoreRPC(name: "CoreSSH", schemaVersion: 1)
public protocol CoreSSHService: Sendable {
    @RPCMethod(idempotent: true)
    func fetchSSHIdentitySnapshot() async throws -> SSHPublicIdentitySnapshot
    func signSSHRequest(_ request: SSHBridgeSignRequest) async throws -> SSHBridgeSignResponse
    func cancelSSHRequest(requestID: UUID) async
}

// MARK: - Default Domain Adapters

/// Adapts any `VaultCoreServicing` implementation (such as `VaultContainer`) to `CoreUIService`,
/// enforcing server-side `CoreRPCServerContext.stagedFileURL` handling for `createSend` and `importVault`.
public struct VaultCoreUIServiceAdapter: CoreUIService, Sendable {
    public let service: any VaultCoreServicing

    public init(service: any VaultCoreServicing) {
        self.service = service
    }

    public func accounts() async throws -> [AccountInfo] {
        try await service.accounts()
    }

    public func activeAccount() async throws -> AccountInfo? {
        try await service.activeAccount()
    }

    public func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        try await service.switchActiveAccount(accountID: accountID)
    }

    public func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await service.signIn(request)
    }

    public func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws -> PendingDeviceLoginRequest {
        try await service.requestDeviceLogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email
        )
    }

    public func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome {
        try await service.pollDeviceLogin(
            requestID: requestID,
            twoFactorProvider: twoFactorProvider,
            twoFactorToken: twoFactorToken,
            rememberTwoFactor: rememberTwoFactor
        )
    }

    public func cancelDeviceLogin(requestID: String) async {
        await service.cancelDeviceLogin(requestID: requestID)
    }

    public func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        try await service.pendingDeviceApprovals(accountID: accountID)
    }

    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await service.respondToDeviceApproval(
            accountID: accountID,
            requestID: requestID,
            approve: approve,
            expectedFingerprintPhrase: expectedFingerprintPhrase
        )
    }

    public func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        try await service.twoFactorProviderStatuses(accountID: accountID)
    }

    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        try await service.beginAuthenticatorTwoFactorSetup(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {
        try await service.enableAuthenticatorTwoFactor(
            accountID: accountID,
            masterPassword: masterPassword,
            secretKey: secretKey,
            verificationCode: verificationCode
        )
    }

    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        try await service.disableTwoFactorProvider(
            accountID: accountID,
            provider: provider,
            masterPassword: masterPassword
        )
    }

    public func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        try await service.twoFactorRecoveryCode(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    public func sendTwoFactorEmailCode(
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

    public func requestPasswordHint(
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

    public func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await service.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    public func unlockWithBiometrics(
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

    public func enableBiometricUnlock(accountID: String) async throws {
        try await service.enableBiometricUnlock(accountID: accountID)
    }

    public func disableBiometricUnlock(accountID: String) async throws {
        try await service.disableBiometricUnlock(accountID: accountID)
    }

    @discardableResult
    public func lock(accountID: String) async -> LockResult {
        await service.lock(accountID: accountID)
    }

    @discardableResult
    public func lockAll() async -> LockResult {
        await service.lockAll()
    }

    public func signOut(accountID: String) async throws {
        try await service.signOut(accountID: accountID)
    }

    public func vaultOverview(accountID: String) async throws -> VaultOverview {
        try await service.vaultOverview(accountID: accountID)
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        try await service.querySummaries(accountID: accountID, request: request)
    }

    public func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await service.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    public func cipherEditDraft(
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

    public func revealSecret(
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

    public func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        try await service.totpCode(accountID: accountID, cipherID: cipherID, at: date)
    }

    public func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        try await service.activeTOTPCodes(accountID: accountID, at: date)
    }

    public func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        try await service.createCipher(accountID: accountID, draft: draft)
    }

    public func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await service.patchCipher(accountID: accountID, patch: patch)
    }

    public func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await service.updateCipherCollections(
            accountID: accountID,
            cipherID: cipherID,
            collectionIDs: collectionIDs,
            repromptPassword: repromptPassword
        )
    }

    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await service.cloneCipher(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    public func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        try await service.deletePasskey(
            accountID: accountID,
            cipherID: cipherID,
            credentialID: credentialID,
            repromptPassword: repromptPassword
        )
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        try await service.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        try await service.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        try await service.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await service.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await service.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        try await service.emptyTrash(accountID: accountID)
    }

    public func recordUse(accountID: String, cipherID: String, context: String) async throws {
        try await service.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    public func uploadAttachment(
        accountID: String,
        cipherID: String,
        originalFileName: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        guard let stagedURL = CoreRPCServerContext.stagedFileURL else {
            throw VaultCoreError.invalidInput("Attachment upload over XPC requires a transferred FileHandle.")
        }
        return try await service.uploadAttachment(
            accountID: accountID,
            cipherID: cipherID,
            fileURL: stagedURL,
            fileName: originalFileName,
            repromptPassword: repromptPassword
        )
    }

    public func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        let downloaded = try await service.downloadAttachment(
            accountID: accountID,
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        )
        // Stream decrypted attachment bytes out-of-band via an immediately-unlinked anonymous
        // `FileHandle` so large attachments never hit the 4 MiB OVRP binary-plist frame cap.
        if let outgoingBox = CoreRPCServerContext.outgoingFileHandleBox, !downloaded.data.isEmpty {
            let handle = try CoreRPCAnonymousFileHandle.make(
                containing: downloaded.data,
                prefix: "openvault-attachment"
            )
            outgoingBox.store(CoreRPCSendableFileHandle(handle))
            return DownloadedAttachment(
                id: downloaded.id,
                fileName: downloaded.fileName,
                data: Data()
            )
        }
        return downloaded
    }

    public func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        try await service.deleteAttachment(
            accountID: accountID,
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        )
    }

    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await service.createFolder(accountID: accountID, name: name)
    }

    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await service.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        try await service.deleteFolder(accountID: accountID, folderID: folderID)
    }

    public func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        try await service.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    public func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        try await service.pendingOutbox(accountID: accountID)
    }

    public func resolveOutboxIssue(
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

    public func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await service.drainPasskeyHandoffs(accountID: accountID)
    }

    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        try await service.listSends(accountID: accountID)
    }

    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        originalFileName: String?
    ) async throws -> PlaintextSend {
        let stagedURL = CoreRPCServerContext.stagedFileURL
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

    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await service.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }

    public func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        try await service.removeSendPassword(accountID: accountID, sendID: sendID)
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        try await service.deleteSend(accountID: accountID, sendID: sendID)
    }

    public func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let effectiveData: Data
        if data.isEmpty, let stagedURL = CoreRPCServerContext.stagedFileURL {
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

    public func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        let payload = try await service.exportVault(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword
        )
        // Stream export payloads out-of-band over XPC via an immediately-unlinked anonymous
        // `FileHandle` so large vault exports never hit the 4 MiB OVRP binary-plist frame cap.
        if let outgoingBox = CoreRPCServerContext.outgoingFileHandleBox, !payload.data.isEmpty {
            let handle = try CoreRPCAnonymousFileHandle.make(
                containing: payload.data,
                prefix: "openvault-export"
            )
            outgoingBox.store(CoreRPCSendableFileHandle(handle))
            return TransferExportPayload(
                data: Data(),
                suggestedFileExtension: payload.suggestedFileExtension,
                isEncrypted: payload.isEncrypted,
                excludedAttachmentsCount: payload.excludedAttachmentsCount,
                excludedTrashCount: payload.excludedTrashCount,
                excludedUnsupportedTypesCount: payload.excludedUnsupportedTypesCount
            )
        }
        return payload
    }

    public func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await service.healthReport(accountID: accountID)
    }

    public func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        try await service.checkVaultBreaches(accountID: accountID)
    }

    public func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult {
        try await service.checkCipherPasswordBreach(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    public func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        try await service.changeMasterPassword(
            accountID: accountID,
            currentPassword: currentPassword,
            newPassword: newPassword,
            hint: hint
        )
    }

    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        try await service.changeKDF(
            accountID: accountID,
            masterPassword: masterPassword,
            newParameters: newParameters
        )
    }

    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await service.upgradeLegacyCipherKeys(accountID: accountID)
    }

    public func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await service.generatorHistory(accountID: accountID)
    }

    public func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await service.recordGeneratedSecret(accountID: accountID, value: value)
    }

    public func clearGeneratorHistory(accountID: String) async throws {
        try await service.clearGeneratorHistory(accountID: accountID)
    }

    public func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        try await service.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }

    public func corePolicyPreferences() async throws -> CorePolicySnapshot {
        try await service.corePolicyPreferences()
    }

    public func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await service.updateCorePolicyPreferences(patch)
    }

    public func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data? {
        try await service.fetchWebsiteIcon(accountID: accountID, domain: domain)
    }

    public func sshAgentStatus() async -> SSHAgentStatus {
        await service.sshAgentStatus()
    }

    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await service.setSSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath
        )
    }
}

/// Adapts any `VaultCoreServicing` implementation to the isolated `CoreSSHService` contract.
public struct VaultCoreSSHServiceAdapter: CoreSSHService, Sendable {
    public let service: any VaultCoreServicing
    public let identitySnapshotProvider: (@Sendable () async throws -> SSHPublicIdentitySnapshot)?
    public let onCancel: (@Sendable (UUID) async -> Void)?

    public init(
        service: any VaultCoreServicing,
        identitySnapshotProvider: (@Sendable () async throws -> SSHPublicIdentitySnapshot)? = nil,
        onCancel: (@Sendable (UUID) async -> Void)? = nil
    ) {
        self.service = service
        self.identitySnapshotProvider = identitySnapshotProvider
        self.onCancel = onCancel
    }

    public func fetchSSHIdentitySnapshot() async throws -> SSHPublicIdentitySnapshot {
        if let identitySnapshotProvider {
            return try await identitySnapshotProvider()
        }
        return SSHPublicIdentitySnapshot(
            generation: 0,
            lockEpoch: 0,
            isEnabled: false,
            useBitwardenCompatPath: false,
            activeAccountID: nil,
            identities: [],
            isVaultUnlocked: false
        )
    }

    public func signSSHRequest(_ request: SSHBridgeSignRequest) async throws -> SSHBridgeSignResponse {
        try await service.signSSHBridgeRequest(request)
    }

    public func cancelSSHRequest(requestID: UUID) async {
        await onCancel?(requestID)
    }
}
