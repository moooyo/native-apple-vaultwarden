import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

/// Minimal `VaultCoreServicing` + `FileUploadRecoveryServicing` + `AccountRemovalServicing`
/// test double focused on file upload recovery ViewModel regressions.
private actor FileUploadRecoveryMockCore: VaultCoreServicing, FileUploadRecoveryServicing, AccountRemovalServicing {
    private let base = MockVaultCoreService()

    var uploadsByAccount: [String: [PendingFileUpload]] = [:]
    var outboxByAccount: [String: [OutboxRow]] = [:]
    var removalAssessmentByAccount: [String: RemovalAssessment] = [:]

    var pendingUploadsHandler: (@Sendable (String) async throws -> [PendingFileUpload])?
    var resumeHandler: (@Sendable (String, UUID, String?) async throws -> Void)?
    var discardHandler: (@Sendable (String, UUID) async throws -> Void)?
    var uploadAttachmentHandler: (@Sendable (String, String, URL, String?, String?) async throws -> CipherDetailView)?

    private(set) var resumeCalls: [(accountID: String, jobID: UUID, repromptPassword: String?)] = []
    private(set) var discardCalls: [(accountID: String, jobID: UUID)] = []

    func setUploads(_ uploads: [PendingFileUpload], for accountID: String) {
        uploadsByAccount[accountID] = uploads
    }

    func setOutbox(_ rows: [OutboxRow], for accountID: String) {
        outboxByAccount[accountID] = rows
    }

    func setRemovalAssessment(_ assessment: RemovalAssessment, for accountID: String) {
        removalAssessmentByAccount[accountID] = assessment
    }

    func setPendingUploadsHandler(_ handler: (@Sendable (String) async throws -> [PendingFileUpload])?) {
        pendingUploadsHandler = handler
    }

    func setResumeHandler(_ handler: (@Sendable (String, UUID, String?) async throws -> Void)?) {
        resumeHandler = handler
    }

    func setDiscardHandler(_ handler: (@Sendable (String, UUID) async throws -> Void)?) {
        discardHandler = handler
    }

    func setUploadAttachmentHandler(_ handler: (@Sendable (String, String, URL, String?, String?) async throws -> CipherDetailView)?) {
        uploadAttachmentHandler = handler
    }

    func setCreateSendHandler(_ handler: (@Sendable (String, SendDraftInput, URL?) async throws -> PlaintextSend)?) async {
        await base.setCreateSendHandler(handler)
    }

    func setCipherDetail(_ cipher: PlaintextCipher, id: String) async {
        await base.setCipherDetail(cipher, id: id)
    }

    // MARK: - FileUploadRecoveryServicing

    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] {
        if let pendingUploadsHandler {
            return try await pendingUploadsHandler(accountID)
        }
        return uploadsByAccount[accountID] ?? []
    }

    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {
        resumeCalls.append((accountID: accountID, jobID: jobID, repromptPassword: repromptPassword))
        if let resumeHandler {
            try await resumeHandler(accountID, jobID, repromptPassword)
            return
        }
        uploadsByAccount[accountID]?.removeAll { $0.id == jobID }
    }

    func discardFileUpload(accountID: String, jobID: UUID) async throws {
        discardCalls.append((accountID: accountID, jobID: jobID))
        if let discardHandler {
            try await discardHandler(accountID, jobID)
            return
        }
        uploadsByAccount[accountID]?.removeAll { $0.id == jobID }
    }

    // MARK: - AccountRemovalServicing

    func assessRemoval(accountID: String) async throws -> RemovalAssessment {
        removalAssessmentByAccount[accountID] ?? RemovalAssessment(
            accountID: accountID,
            queued: 0,
            staged: 0,
            unfinishedImports: 0,
            pendingUploads: 0
        )
    }

    func removeFromDevice(_ assessment: RemovalAssessment) async throws {
        _ = assessment
    }

    // MARK: - Sync & Outbox

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        (outboxByAccount[accountID] ?? []).map(PendingChangeSummary.init)
    }

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        try await base.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        outboxByAccount[accountID]?.removeAll { $0.id == outboxID }
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await base.drainPasskeyHandoffs(accountID: accountID)
    }

    // MARK: - Forwarded VaultCoreServicing

    func events() async -> AsyncStream<VaultSessionEvent> { await base.events() }
    func emit(_ event: VaultSessionEvent) async { await base.emit(event) }
    func accounts() async throws -> [AccountInfo] { try await base.accounts() }
    func activeAccount() async throws -> AccountInfo? { try await base.activeAccount() }
    func switchActiveAccount(accountID: String) async throws -> AccountInfo { try await base.switchActiveAccount(accountID: accountID) }
    func signIn(_ request: LoginRequest) async throws -> LoginOutcome { try await base.signIn(request) }
    func requestDeviceLogin(serverURL: String, identityURL: String?, apiURL: String?, email: String, homelabConfig: HomelabNetworkConfigPatch?) async throws -> PendingDeviceLoginRequest {
        try await base.requestDeviceLogin(serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, email: email, homelabConfig: homelabConfig)
    }
    func pollDeviceLogin(requestID: String, twoFactorProvider: TwoFactorProvider?, twoFactorToken: String?, rememberTwoFactor: Bool) async throws -> DeviceLoginPollOutcome {
        try await base.pollDeviceLogin(requestID: requestID, twoFactorProvider: twoFactorProvider, twoFactorToken: twoFactorToken, rememberTwoFactor: rememberTwoFactor)
    }
    func cancelDeviceLogin(requestID: String) async { await base.cancelDeviceLogin(requestID: requestID) }
    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] { try await base.pendingDeviceApprovals(accountID: accountID) }
    func respondToDeviceApproval(accountID: String, requestID: String, approve: Bool, expectedFingerprintPhrase: String?) async throws {
        try await base.respondToDeviceApproval(accountID: accountID, requestID: requestID, approve: approve, expectedFingerprintPhrase: expectedFingerprintPhrase)
    }
    func sendTwoFactorEmailCode(serverURL: String, identityURL: String?, apiURL: String?, email: String, password: String, homelabConfig: HomelabNetworkConfigPatch?) async throws {
        try await base.sendTwoFactorEmailCode(serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, email: email, password: password, homelabConfig: homelabConfig)
    }
    func requestPasswordHint(serverURL: String, identityURL: String?, apiURL: String?, email: String, homelabConfig: HomelabNetworkConfigPatch?) async throws {
        try await base.requestPasswordHint(serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, email: email, homelabConfig: homelabConfig)
    }
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo { try await base.unlockWithMasterPassword(accountID: accountID, password: password) }
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo { try await base.unlockWithBiometrics(accountID: accountID, reason: reason) }
    func enableBiometricUnlock(accountID: String) async throws { try await base.enableBiometricUnlock(accountID: accountID) }
    func disableBiometricUnlock(accountID: String) async throws { try await base.disableBiometricUnlock(accountID: accountID) }
    func lock(accountID: String) async -> LockResult { await base.lock(accountID: accountID) }
    func lockAll() async -> LockResult { await base.lockAll() }
    func signOut(accountID: String) async throws { try await base.signOut(accountID: accountID) }
    func vaultOverview(accountID: String) async throws -> VaultOverview { try await base.vaultOverview(accountID: accountID) }
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse { try await base.querySummaries(accountID: accountID, request: request) }
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView { try await base.cipherDetail(accountID: accountID, cipherID: cipherID) }
    func cipherEditDraft(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherEditDraft { try await base.cipherEditDraft(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword) }
    func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind, repromptPassword: String?) async throws -> String { try await base.revealSecret(accountID: accountID, cipherID: cipherID, field: field, repromptPassword: repromptPassword) }
    func totpCode(accountID: String, cipherID: String, at: Date) async throws -> TOTPCodeSnapshot { try await base.totpCode(accountID: accountID, cipherID: cipherID, at: at) }
    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] { try await base.activeTOTPCodes(accountID: accountID, at: at) }
    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary { try await base.createCipher(accountID: accountID, draft: draft) }
    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary { try await base.patchCipher(accountID: accountID, patch: patch) }
    func trashCipher(accountID: String, cipherID: String) async throws { try await base.trashCipher(accountID: accountID, cipherID: cipherID) }
    func restoreCipher(accountID: String, cipherID: String) async throws { try await base.restoreCipher(accountID: accountID, cipherID: cipherID) }
    func archiveCipher(accountID: String, cipherID: String) async throws { try await base.archiveCipher(accountID: accountID, cipherID: cipherID) }
    func unarchiveCipher(accountID: String, cipherID: String) async throws { try await base.unarchiveCipher(accountID: accountID, cipherID: cipherID) }
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws { try await base.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID) }
    func emptyTrash(accountID: String) async throws -> Int { try await base.emptyTrash(accountID: accountID) }
    func recordUse(accountID: String, cipherID: String, context: String) async throws { try await base.recordUse(accountID: accountID, cipherID: cipherID, context: context) }
    func uploadAttachment(accountID: String, cipherID: String, fileURL: URL, fileName: String?, repromptPassword: String?) async throws -> CipherDetailView {
        if let uploadAttachmentHandler {
            return try await uploadAttachmentHandler(accountID, cipherID, fileURL, fileName, repromptPassword)
        }
        return try await base.uploadAttachment(accountID: accountID, cipherID: cipherID, fileURL: fileURL, fileName: fileName, repromptPassword: repromptPassword)
    }
    func downloadAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> DownloadedAttachment { try await base.downloadAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword) }
    func deleteAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> CipherDetailView { try await base.deleteAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword) }
    func createFolder(accountID: String, name: String) async throws -> FolderSummary { try await base.createFolder(accountID: accountID, name: name) }
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary { try await base.renameFolder(accountID: accountID, folderID: folderID, name: name) }
    func deleteFolder(accountID: String, folderID: String) async throws { try await base.deleteFolder(accountID: accountID, folderID: folderID) }
    func listSends(accountID: String) async throws -> [PlaintextSend] { try await base.listSends(accountID: accountID) }
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> PlaintextSend { try await base.createSend(accountID: accountID, draft: draft, fileURL: fileURL) }
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend { try await base.updateSend(accountID: accountID, sendID: sendID, draft: draft) }
    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend { try await base.removeSendPassword(accountID: accountID, sendID: sendID) }
    func deleteSend(accountID: String, sendID: String) async throws { try await base.deleteSend(accountID: accountID, sendID: sendID) }
    func importVault(accountID: String, data: Data, format: TransferImportFormat, password: String?, destinationFolderID: String?) async throws -> TransferImportSummary { try await base.importVault(accountID: accountID, data: data, format: format, password: password, destinationFolderID: destinationFolderID) }
    func exportVault(accountID: String, masterPassword: String, format: TransferExportFormat, exportPassword: String?) async throws -> TransferExportPayload { try await base.exportVault(accountID: accountID, masterPassword: masterPassword, format: format, exportPassword: exportPassword) }
    func healthReport(accountID: String) async throws -> VaultHealthReport { try await base.healthReport(accountID: accountID) }
    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary { try await base.upgradeLegacyCipherKeys(accountID: accountID) }
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] { try await base.generatorHistory(accountID: accountID) }
    func recordGeneratedSecret(accountID: String, value: String) async throws { try await base.recordGeneratedSecret(accountID: accountID, value: value) }
    func clearGeneratorHistory(accountID: String) async throws { try await base.clearGeneratorHistory(accountID: accountID) }
    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws { try await base.setAutoFillIndependentBiometric(enabled, accountID: accountID) }
    func corePolicyPreferences() async throws -> CorePolicySnapshot { try await base.corePolicyPreferences() }
    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot { try await base.updateCorePolicyPreferences(patch) }
    func sshAgentStatus() async -> SSHAgentStatus { await base.sshAgentStatus() }
    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus { try await base.setSSHAgentEnabled(enabled, useBitwardenCompatPath: useBitwardenCompatPath) }
}

@MainActor
@Suite("v5 File Upload Recovery ViewModel Regressions")
struct FileUploadRecoveryViewModelTests {
    @Test("An upload finishing in another scene refreshes the visible list without a pull", .timeLimit(.minutes(1)))
    func foregroundUpdates() async {
        let mock = FileUploadRecoveryMockCore()
        let vm = SyncStatusViewModel(core: mock)
        let started = AsyncGate()
        let changed = AsyncGate()
        let active = PendingFileUpload(id: UUID(), kind: .fileSend, state: .reserved, createdAt: Date(),
                                       byteCount: 512, isActive: true)
        await mock.setPendingUploadsHandler { _ in
            await started.enterAndWaitForRelease()
            return [active]
        }
        let watcher = Task { await vm.observeSyncStatus(accountID: "acct-1") }
        defer { watcher.cancel() }
        await started.waitUntilStarted()
        await mock.setPendingUploadsHandler { _ in
            await changed.enterAndWaitForRelease()
            return []
        }
        await mock.emit(.vaultChanged(accountID: "acct-1"))
        await started.release()
        await changed.waitUntilStarted()
        #expect(vm.pendingFileUploads == [active])
        await changed.release()
        await mock.emit(.locked(accountID: "acct-1"))
        await watcher.value
        #expect(vm.pendingFileUploads.isEmpty)
    }

    @Test("SyncStatusViewModel handles core without FileUploadRecoveryServicing cleanly")
    func coreWithoutFileUploadRecoveryStaysEmpty() async {
        let baseMock = MockVaultCoreService()
        let vm = SyncStatusViewModel(core: baseMock)

        await vm.loadOutbox(accountID: "acct-1")
        #expect(vm.pendingFileUploads.isEmpty)
        #expect(vm.hasPendingFileUploads == false)
        #expect(vm.hasFileUploadIssues == false)
        #expect(vm.errorMessage == nil)
    }

    @Test("SyncStatusViewModel is account-scoped, clears stale state, fences late responses, and recovers after reopen")
    func accountScopedAndRecoversAfterReopen() async {
        let mock = FileUploadRecoveryMockCore()
        let acct1Job = PendingFileUpload(
            id: UUID(),
            kind: .attachment,
            state: .needsReview,
            createdAt: Date().addingTimeInterval(-300),
            byteCount: 2048,
            isActive: false
        )
        let acct2Job = PendingFileUpload(
            id: UUID(),
            kind: .fileSend,
            state: .ready,
            createdAt: Date().addingTimeInterval(-60),
            byteCount: 4096,
            isActive: false
        )
        await mock.setUploads([acct1Job], for: "acct-1")
        await mock.setUploads([acct2Job], for: "acct-2")

        let vm = SyncStatusViewModel(core: mock)
        await vm.loadOutbox(accountID: "acct-1")
        #expect(vm.pendingFileUploads == [acct1Job])
        #expect(vm.hasFileUploadIssues == true)
        #expect(vm.fileUploadIssueCount == 1)

        // Start a delayed load for acct-1, then switch to acct-2 before it completes.
        let gate = AsyncGate()
        await mock.setPendingUploadsHandler { accountID in
            if accountID == "acct-1" {
                await gate.enterAndWaitForRelease()
                return [acct1Job]
            }
            return [acct2Job]
        }

        let staleTask = Task { @MainActor in
            await vm.loadPendingFileUploads(accountID: "acct-1")
        }
        await gate.waitUntilStarted()

        // Switching accounts clears acct-1 stale state and loads acct-2.
        await vm.loadOutbox(accountID: "acct-2")
        #expect(vm.pendingFileUploads == [acct2Job])
        #expect(vm.hasFileUploadIssues == false)

        // Release stale acct-1 task -> fenced by generation, must not overwrite acct-2.
        await gate.release()
        await staleTask.value
        #expect(vm.pendingFileUploads == [acct2Job])

        // Surface an error on load, then recover cleanly when reopened.
        await mock.setPendingUploadsHandler { _ in
            throw VaultCoreError.storage("Upload store temporarily unavailable")
        }
        await vm.loadOutbox(accountID: "acct-2")
        #expect(vm.errorMessage != nil)

        await mock.setPendingUploadsHandler(nil)
        await vm.loadOutbox(accountID: "acct-2")
        #expect(vm.errorMessage == nil)
        #expect(vm.pendingFileUploads == [acct2Job])
    }

    @Test("Active and unavailable file upload jobs enforce action gates; reprompt password forwards cleanly")
    func activeUnavailableAndRepromptGating() async throws {
        let mock = FileUploadRecoveryMockCore()
        let activeJob = PendingFileUpload(
            id: UUID(),
            kind: .attachment,
            state: .ready,
            createdAt: Date(),
            byteCount: 1024,
            isActive: true
        )
        let unavailableJob = PendingFileUpload(
            id: UUID(),
            kind: .fileSend,
            state: .unavailable,
            createdAt: Date(),
            byteCount: 512,
            isActive: false
        )
        let protectedReviewJob = PendingFileUpload(
            id: UUID(),
            kind: .attachment,
            state: .needsReview,
            createdAt: Date(),
            byteCount: 8192,
            isActive: false,
            requiresReprompt: true
        )
        let normalReadyJob = PendingFileUpload(
            id: UUID(),
            kind: .fileSend,
            state: .ready,
            createdAt: Date(),
            byteCount: 4096,
            isActive: false,
            requiresReprompt: false
        )

        await mock.setUploads([activeJob, unavailableJob, protectedReviewJob, normalReadyJob], for: "acct-1")
        let vm = SyncStatusViewModel(core: mock)
        await vm.loadPendingFileUploads(accountID: "acct-1")

        // Active job must not allow resume or discard.
        #expect(vm.canResumeFileUpload(activeJob) == false)
        #expect(vm.canDiscardFileUpload(activeJob) == false)
        try await vm.resumeFileUpload(accountID: "acct-1", jobID: activeJob.id, repromptPassword: nil)
        try await vm.discardFileUpload(accountID: "acct-1", jobID: activeJob.id)
        #expect(await mock.resumeCalls.isEmpty)
        #expect(await mock.discardCalls.isEmpty)

        // Unavailable job must not allow resume, but must allow explicit local discard.
        #expect(vm.canResumeFileUpload(unavailableJob) == false)
        #expect(vm.canDiscardFileUpload(unavailableJob) == true)
        try await vm.resumeFileUpload(accountID: "acct-1", jobID: unavailableJob.id, repromptPassword: nil)
        #expect(await mock.resumeCalls.isEmpty)

        try await vm.discardFileUpload(accountID: "acct-1", jobID: unavailableJob.id)
        let discards = await mock.discardCalls
        #expect(discards.count == 1)
        #expect(discards[0].jobID == unavailableJob.id)
        #expect(vm.pendingFileUploads.contains { $0.id == unavailableJob.id } == false)

        // needsReview job with requiresReprompt forwards password on server check.
        #expect(vm.canResumeFileUpload(protectedReviewJob) == true)
        try await vm.resumeFileUpload(
            accountID: "acct-1",
            jobID: protectedReviewJob.id,
            repromptPassword: "master-secret-password"
        )

        // Non-reprompt ready job passes nil.
        #expect(vm.canResumeFileUpload(normalReadyJob) == true)
        try await vm.resumeFileUpload(accountID: "acct-1", jobID: normalReadyJob.id, repromptPassword: nil)

        let resumes = await mock.resumeCalls
        #expect(resumes.count == 2)
        #expect(resumes[0].jobID == protectedReviewJob.id)
        #expect(resumes[0].repromptPassword == "master-secret-password")
        #expect(resumes[1].jobID == normalReadyJob.id)
        #expect(resumes[1].repromptPassword == nil)
        #expect(vm.activeFileUploadID == nil)
    }

    @Test("Resume failure surfaces error and reloads current upload state")
    func resumeFailureSurfacesErrorAndRefreshesState() async {
        let mock = FileUploadRecoveryMockCore()
        let jobID = UUID()
        let initial = PendingFileUpload(
            id: jobID,
            kind: .attachment,
            state: .verifying,
            createdAt: Date(),
            byteCount: 2048,
            isActive: false
        )
        let transitioned = PendingFileUpload(
            id: jobID,
            kind: .attachment,
            state: .needsReview,
            createdAt: initial.createdAt,
            byteCount: 2048,
            isActive: false
        )
        await mock.setUploads([initial], for: "acct-1")
        await mock.setResumeHandler { accountID, _, _ in
            await mock.setUploads([transitioned], for: accountID)
            throw VaultCoreError.offline
        }

        let vm = SyncStatusViewModel(core: mock)
        await vm.loadPendingFileUploads(accountID: "acct-1")

        await #expect(throws: VaultCoreError.offline) {
            try await vm.resumeFileUpload(accountID: "acct-1", jobID: jobID, repromptPassword: nil)
        }
        #expect(vm.errorMessage == VaultCoreError.offline.localizedDescription)
        #expect(vm.pendingFileUploads == [transitioned])
        #expect(vm.activeFileUploadID == nil)
    }

    @Test("FileUploadPendingError on createSend and uploadAttachment surfaces local-saved Sync Status notice in EN and zh-Hans")
    func fileUploadPendingErrorOnSendAndAttachment() async throws {
        let mock = FileUploadRecoveryMockCore()
        let jobID = UUID()
        let pendingError = FileUploadPendingError(jobID: jobID)

        // Localization check for EN and zh-Hans.
        let key = pendingError.localizedDescription
        let enText = VaultSharedStrings.localized(key, locale: Locale(identifier: "en"))
        let zhText = VaultSharedStrings.localized(key, locale: Locale(identifier: "zh-Hans"))
        #expect(enText.contains("Sync Status"))
        #expect(enText.contains("saved on this device"))
        #expect(zhText.contains("同步状态"))
        #expect(zhText.contains("保存在此设备"))

        // 1. File Send creation throws FileUploadPendingError -> statusMessage set, errorMessage nil.
        await mock.setCreateSendHandler { _, _, _ in
            throw pendingError
        }
        let sendVM = SendWorkspaceViewModel(core: mock)
        let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent("test-\(UUID().uuidString).bin")
        try Data("payload".utf8).write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        await #expect(throws: FileUploadPendingError.self) {
            _ = try await sendVM.createSend(
                accountID: "acct-1",
                draft: SendDraftInput(
                    type: .file,
                    name: "Report",
                    fileName: "report.bin",
                    deletionDate: Date().addingTimeInterval(3600)
                ),
                fileURL: tempFile
            )
        }
        #expect(sendVM.statusMessage == pendingError.localizedDescription)
        #expect(sendVM.errorMessage == nil)
        #expect(sendVM.isSubmitting == false)

        // 2. Attachment upload (including reprompt-protected cipher) throws FileUploadPendingError ->
        //    statusMessage set, errorMessage nil; wrong password sets errorMessage instead.
        let protectedCipher = PlaintextCipher(id: "cipher-1", type: .login, name: "Bank", reprompt: 1)
        await mock.setCipherDetail(protectedCipher, id: "cipher-1")
        await mock.setUploadAttachmentHandler { _, _, _, _, repromptPassword in
            if repromptPassword != "correct-password" {
                throw VaultCoreError.invalidCredentials
            }
            throw pendingError
        }

        let detailVM = ItemDetailViewModel(core: mock)
        _ = await detailVM.load(accountID: "acct-1", cipherID: "cipher-1")
        #expect(detailVM.requiresReprompt == true)

        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await detailVM.uploadAttachment(
                fileURL: tempFile,
                fileName: "report.bin",
                repromptPassword: "wrong"
            )
        }
        #expect(detailVM.errorMessage == VaultCoreError.invalidCredentials.localizedDescription)
        #expect(detailVM.statusMessage == nil)

        await #expect(throws: FileUploadPendingError.self) {
            _ = try await detailVM.uploadAttachment(
                fileURL: tempFile,
                fileName: "report.bin",
                repromptPassword: "correct-password"
            )
        }
        #expect(detailVM.statusMessage == pendingError.localizedDescription)
        #expect(detailVM.errorMessage == nil)
        #expect(detailVM.isUploadingAttachment == false)
    }

    @Test("RemovalAssessment exposes pendingUploads count and blocks removal when > 0")
    func removalAssessmentIncludesPendingUploads() async {
        let mock = FileUploadRecoveryMockCore()
        let expected = RemovalAssessment(
            accountID: "acct-1",
            queued: 0,
            staged: 0,
            unfinishedImports: 0,
            pendingUploads: 2
        )
        await mock.setRemovalAssessment(expected, for: "acct-1")

        let sessionVM = AppSessionViewModel(core: mock)
        let assessment = await sessionVM.assessRemoval(accountID: "acct-1")
        #expect(assessment?.pendingUploads == 2)
        #expect(assessment?.hasPendingWork == true)
    }
}
