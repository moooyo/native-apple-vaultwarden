import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

/// Minimal `VaultCoreServicing` test double focused on Phase 7 sync & AutoFill handoff flows,
/// delegating non-sync protocol requirements to `MockVaultCoreService` without modifying shared fixtures.
private actor Phase7SyncMockCore: VaultCoreServicing {
    private let base = MockVaultCoreService()

    var pendingStatusResult: Result<PendingAutoFillHandoffStatus, Error> = .success(PendingAutoFillHandoffStatus())
    var outboxRows: [OutboxRow] = []
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var drainHandler: (@Sendable (String) async throws -> Int)?
    private(set) var syncCallCount: Int = 0
    private(set) var drainCallCount: Int = 0

    func setPendingStatusResult(_ result: Result<PendingAutoFillHandoffStatus, Error>) {
        pendingStatusResult = result
    }

    func setOutboxRows(_ rows: [OutboxRow]) {
        outboxRows = rows
    }

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setDrainHandler(_ handler: (@Sendable (String) async throws -> Int)?) {
        drainHandler = handler
    }

    // MARK: - VaultSyncServicing

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCallCount += 1
        if let syncHandler {
            return try await syncHandler(accountID, forceFullSync)
        }
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0, flushedOutboxOperations: 0)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        _ = accountID
        return outboxRows.map(PendingChangeSummary.init)
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        _ = (accountID, action)
        outboxRows.removeAll { $0.id == outboxID }
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        drainCallCount += 1
        if let drainHandler {
            return try await drainHandler(accountID)
        }
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        _ = accountID
        return try pendingStatusResult.get()
    }

    // MARK: - Forwarded VaultSessionServicing

    func events() async -> AsyncStream<VaultSessionEvent> { await base.events() }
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
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await base.unlockWithMasterPassword(accountID: accountID, password: password)
    }
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        try await base.unlockWithBiometrics(accountID: accountID, reason: reason)
    }
    func enableBiometricUnlock(accountID: String) async throws { try await base.enableBiometricUnlock(accountID: accountID) }
    func disableBiometricUnlock(accountID: String) async throws { try await base.disableBiometricUnlock(accountID: accountID) }
    func lock(accountID: String) async -> LockResult { await base.lock(accountID: accountID) }
    func lockAll() async -> LockResult { await base.lockAll() }
    func signOut(accountID: String) async throws { try await base.signOut(accountID: accountID) }

    // MARK: - Forwarded VaultItemServicing

    func vaultOverview(accountID: String) async throws -> VaultOverview { try await base.vaultOverview(accountID: accountID) }
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        try await base.querySummaries(accountID: accountID, request: request)
    }
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView { try await base.cipherDetail(accountID: accountID, cipherID: cipherID) }
    func cipherEditDraft(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherEditDraft {
        try await base.cipherEditDraft(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
    }
    func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind, repromptPassword: String?) async throws -> String {
        try await base.revealSecret(accountID: accountID, cipherID: cipherID, field: field, repromptPassword: repromptPassword)
    }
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
        try await base.uploadAttachment(accountID: accountID, cipherID: cipherID, fileURL: fileURL, fileName: fileName, repromptPassword: repromptPassword)
    }
    func downloadAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> DownloadedAttachment {
        try await base.downloadAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
    }
    func deleteAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> CipherDetailView {
        try await base.deleteAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
    }
    func createFolder(accountID: String, name: String) async throws -> FolderSummary { try await base.createFolder(accountID: accountID, name: name) }
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await base.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }
    func deleteFolder(accountID: String, folderID: String) async throws { try await base.deleteFolder(accountID: accountID, folderID: folderID) }

    // MARK: - Forwarded VaultSendServicing & VaultToolsServicing & VaultSSHAgentServicing

    func listSends(accountID: String) async throws -> [PlaintextSend] { try await base.listSends(accountID: accountID) }
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> PlaintextSend {
        try await base.createSend(accountID: accountID, draft: draft, fileURL: fileURL)
    }
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend {
        try await base.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }
    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        try await base.removeSendPassword(accountID: accountID, sendID: sendID)
    }
    func deleteSend(accountID: String, sendID: String) async throws { try await base.deleteSend(accountID: accountID, sendID: sendID) }

    func importVault(accountID: String, data: Data, format: TransferImportFormat, password: String?, destinationFolderID: String?) async throws -> TransferImportSummary {
        try await base.importVault(accountID: accountID, data: data, format: format, password: password, destinationFolderID: destinationFolderID)
    }
    func exportVault(accountID: String, masterPassword: String, format: TransferExportFormat, exportPassword: String?) async throws -> TransferExportPayload {
        try await base.exportVault(accountID: accountID, masterPassword: masterPassword, format: format, exportPassword: exportPassword)
    }
    func healthReport(accountID: String) async throws -> VaultHealthReport { try await base.healthReport(accountID: accountID) }
    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary { try await base.upgradeLegacyCipherKeys(accountID: accountID) }
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] { try await base.generatorHistory(accountID: accountID) }
    func recordGeneratedSecret(accountID: String, value: String) async throws { try await base.recordGeneratedSecret(accountID: accountID, value: value) }
    func clearGeneratorHistory(accountID: String) async throws { try await base.clearGeneratorHistory(accountID: accountID) }
    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        try await base.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }
    func corePolicyPreferences() async throws -> CorePolicySnapshot { try await base.corePolicyPreferences() }
    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await base.updateCorePolicyPreferences(patch)
    }
    func sshAgentStatus() async -> SSHAgentStatus { await base.sshAgentStatus() }
    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        try await base.setSSHAgentEnabled(enabled, useBitwardenCompatPath: useBitwardenCompatPath)
    }
}

@MainActor
@Suite("Phase 7 — SyncStatusViewModel AutoFill Handoff & Queued Sync")
struct Phase7HandoffSyncStatusViewModelTests {
    private static let phase7UnsupportedSources: Set<SyncStatusSource> =
        SyncStatusSource.projectionHealth.union([.fileUploads, .searchIndex])

    private static func makeViewModel(core: Phase7SyncMockCore) -> SyncStatusViewModel {
        SyncStatusViewModel(
            core: core,
            unsupportedSources: phase7UnsupportedSources
        )
    }

    @Test("Locked account pending-save prompt surfaces non-sensitive counts and treats unreadable inbox as indeterminate")
    func lockedPendingPromptAndIndeterminateInbox() async {
        let mock = Phase7SyncMockCore()
        await mock.setPendingStatusResult(
            .success(PendingAutoFillHandoffStatus(pendingEventCount: 3, quarantinedEventCount: 0))
        )

        let vm = Self.makeViewModel(core: mock)
        let status = await vm.refreshPendingAutoFillHandoffs(accountID: "acct-1", isAccountLocked: true)
        #expect(status == PendingAutoFillHandoffStatus(pendingEventCount: 3, quarantinedEventCount: 0))
        #expect(vm.hasPendingAutoFillHandoffs == true)
        #expect(vm.isAutoFillStatusIndeterminate == false)
        #expect(vm.lastHandoffOutcome == .waitingForUnlock(pendingCount: 3))

        // Unreadable storage error must set indeterminate flag and never pretend count is zero.
        await mock.setPendingStatusResult(.failure(VaultCoreError.storage("Inbox directory unreadable")))
        let failedStatus = await vm.refreshPendingAutoFillHandoffs(accountID: "acct-1", isAccountLocked: true)
        #expect(failedStatus == nil)
        #expect(vm.isAutoFillStatusIndeterminate == true)
        #expect(vm.hasPendingAutoFillHandoffs == true)
        #expect(vm.lastHandoffOutcome == .needsAttention(quarantinedCount: 0, isIndeterminate: true))
    }

    @Test("Offline import queues sync with truthful pending feedback and upgrades to synced on reconnect")
    func offlineImportQueuesSyncThenUpgradesOnReconnect() async throws {
        let mock = Phase7SyncMockCore()
        let queuedRow = OutboxRow(
            id: 42,
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "local-cipher-1",
            payloadJSON: "{}",
            issue: nil
        )

        await mock.setDrainHandler { _ in
            await mock.setOutboxRows([queuedRow])
            await mock.setPendingStatusResult(.success(PendingAutoFillHandoffStatus(pendingEventCount: 0, quarantinedEventCount: 0)))
            return 1
        }
        await mock.setSyncHandler { _, _ in
            throw VaultCoreError.offline
        }

        let vm = Self.makeViewModel(core: mock)
        let imported = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)

        #expect(imported == 1)
        #expect(vm.lastDrainedPasskeyCount == 1)
        #expect(vm.pendingOutbox.count == 1)
        #expect(vm.hasPendingServerDelivery == true)
        #expect(vm.hasQueuedPostImportSync == true)
        #expect(vm.lastHandoffOutcome == .importedPendingSync(importedCount: 1, queuedOutboxCount: 1))
        #expect(vm.errorMessage != nil)
        #expect(await mock.syncCallCount == 1)

        // Device reconnects and sync succeeds -> outbox empties and status upgrades truthfully to synced.
        await mock.setSyncHandler { _, _ in
            await mock.setOutboxRows([])
            return SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0, flushedOutboxOperations: 1)
        }

        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.pendingOutbox.isEmpty)
        #expect(vm.hasPendingServerDelivery == false)
        #expect(vm.hasQueuedPostImportSync == false)
        #expect(vm.errorMessage == nil)
        #expect(vm.lastHandoffOutcome == .importedAndSynced(importedCount: 1))
    }

    @Test("Handoff import arriving during an in-flight sync triggers one coalesced follow-up sync")
    func importDuringInFlightSyncTriggersCoalescedFollowUpSync() async throws {
        let mock = Phase7SyncMockCore()
        let queuedRow = OutboxRow(
            id: 77,
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "cipher-mid-sync",
            payloadJSON: "{}",
            issue: nil
        )

        let syncEnteredStream = AsyncStream<Void>.makeStream()
        let releaseFirstSyncStream = AsyncStream<Void>.makeStream()
        let callIndex = CounterBox()

        await mock.setSyncHandler { _, _ in
            let current = await callIndex.increment()
            if current == 1 {
                syncEnteredStream.continuation.yield(())
                for await _ in releaseFirstSyncStream.stream {
                    break
                }
                return SyncOutcome(skippedUnchanged: true, syncedCiphers: 0, syncedFolders: 0, flushedOutboxOperations: 0)
            } else {
                await mock.setOutboxRows([])
                return SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0, flushedOutboxOperations: 1)
            }
        }
        await mock.setDrainHandler { _ in
            await mock.setOutboxRows([queuedRow])
            await mock.setPendingStatusResult(.success(PendingAutoFillHandoffStatus()))
            return 1
        }

        let vm = Self.makeViewModel(core: mock)
        let firstSyncTask = Task { @MainActor in
            try await vm.sync(accountID: "acct-1", forceFullSync: false)
        }

        // Wait until first sync is actively in flight.
        for await _ in syncEnteredStream.stream {
            break
        }
        #expect(vm.isSyncing == true)

        // Drain an AutoFill handoff while sync is in flight -> must queue follow-up sync instead of dropping it.
        let imported = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)
        #expect(imported == 1)
        #expect(vm.hasQueuedPostImportSync == true)
        #expect(vm.lastHandoffOutcome == .importedPendingSync(importedCount: 1, queuedOutboxCount: 1))

        // Release first sync -> ViewModel must automatically run the coalesced follow-up sync pass.
        releaseFirstSyncStream.continuation.yield(())
        releaseFirstSyncStream.continuation.finish()

        let finalOutcome = try await firstSyncTask.value
        #expect(finalOutcome.flushedOutboxOperations == 1)
        #expect(await mock.syncCallCount == 2)
        #expect(vm.pendingOutbox.isEmpty)
        #expect(vm.hasQueuedPostImportSync == false)
        #expect(vm.lastHandoffOutcome == .importedAndSynced(importedCount: 1))
    }

    @Test("Partial drain with remaining staged or quarantined files never falsely reports importedAndSynced")
    func partialDrainPreservesStagedRemainingStatus() async throws {
        let mock = Phase7SyncMockCore()
        await mock.setDrainHandler { _ in
            await mock.setPendingStatusResult(
                .success(PendingAutoFillHandoffStatus(pendingEventCount: 2, quarantinedEventCount: 1))
            )
            return 1
        }
        await mock.setSyncHandler { _, _ in
            SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0, flushedOutboxOperations: 1)
        }

        let vm = Self.makeViewModel(core: mock)
        let count = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)
        #expect(count == 1)
        #expect(vm.lastHandoffOutcome == .stagedRemaining(importedCount: 1, pendingCount: 2, quarantinedCount: 1))
    }

    @Test("clear() fences stale async handoff status refreshes")
    func clearFencesStaleRefresh() async {
        let mock = Phase7SyncMockCore()
        await mock.setPendingStatusResult(
            .success(PendingAutoFillHandoffStatus(pendingEventCount: 2, quarantinedEventCount: 1))
        )

        let vm = Self.makeViewModel(core: mock)
        _ = await vm.refreshPendingAutoFillHandoffs(accountID: "acct-1", isAccountLocked: true)
        #expect(vm.hasPendingAutoFillHandoffs == true)

        vm.clear()
        #expect(vm.pendingAutoFillStatus == PendingAutoFillHandoffStatus())
        #expect(vm.isAutoFillStatusIndeterminate == false)
        #expect(vm.lastHandoffOutcome == nil)
        #expect(vm.hasQueuedPostImportSync == false)
    }
}

private actor CounterBox {
    private var value: Int = 0

    func increment() -> Int {
        value += 1
        return value
    }
}
