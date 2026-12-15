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
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var drainHandler: (@Sendable (String) async throws -> Int)?
    private(set) var syncCallCount: Int = 0
    private(set) var drainCallCount: Int = 0

    func setPendingStatusResult(_ result: Result<PendingAutoFillHandoffStatus, Error>) {
        pendingStatusResult = result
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
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0)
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
    func updateCipherCollections(accountID: String, cipherID: String, collectionIDs: [String], repromptPassword: String?) async throws -> CipherSummary {
        try await base.updateCipherCollections(accountID: accountID, cipherID: cipherID, collectionIDs: collectionIDs, repromptPassword: repromptPassword)
    }
    func cloneCipher(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherSummary {
        try await base.cloneCipher(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
    }
    func deletePasskey(accountID: String, cipherID: String, credentialID: String, repromptPassword: String?) async throws -> CipherDetailView {
        try await base.deletePasskey(accountID: accountID, cipherID: cipherID, credentialID: credentialID, repromptPassword: repromptPassword)
    }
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

    func listSendSummaries(accountID: String) async throws -> [SendSummary] {
        try await base.listSendSummaries(accountID: accountID)
    }
    func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView {
        try await base.sendDetail(accountID: accountID, sendID: sendID)
    }
    func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        try await base.revealSendSecret(accountID: accountID, sendID: sendID, field: field)
    }
    func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        try await base.sendEditDraft(accountID: accountID, sendID: sendID)
    }
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> SendSummary {
        try await base.createSend(accountID: accountID, draft: draft, fileURL: fileURL)
    }
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> SendSummary {
        try await base.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }
    func removeSendPassword(accountID: String, sendID: String) async throws -> SendSummary {
        try await base.removeSendPassword(accountID: accountID, sendID: sendID)
    }
    func deleteSend(accountID: String, sendID: String) async throws { try await base.deleteSend(accountID: accountID, sendID: sendID) }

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
    func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig { try await base.homelabNetworkConfig(accountID: accountID) }
    func updateHomelabNetworkConfig(accountID: String, patch: HomelabNetworkConfigPatch) async throws -> HomelabNetworkConfig { try await base.updateHomelabNetworkConfig(accountID: accountID, patch: patch) }
    func sshAgentStatus() async -> SSHAgentStatus { await base.sshAgentStatus() }
    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        try await base.setSSHAgentEnabled(enabled, useBitwardenCompatPath: useBitwardenCompatPath)
    }
}

@MainActor
@Suite("Phase 7 — SyncStatusViewModel AutoFill Handoff & Queued Sync")
struct Phase7HandoffSyncStatusViewModelTests {
    private static func makeViewModel(core: Phase7SyncMockCore) -> SyncStatusViewModel {
        SyncStatusViewModel(core: core)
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

    @Test("Online drain uploads directly and reports importedAndSynced")
    func onlineDrainReportsImportedAndSynced() async throws {
        let mock = Phase7SyncMockCore()
        await mock.setDrainHandler { _ in
            await mock.setPendingStatusResult(.success(PendingAutoFillHandoffStatus(pendingEventCount: 0, quarantinedEventCount: 0)))
            return 1
        }
        await mock.setSyncHandler { _, _ in
            SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0)
        }

        let vm = Self.makeViewModel(core: mock)
        let imported = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)

        #expect(imported == 1)
        #expect(vm.lastDrainedPasskeyCount == 1)
        #expect(vm.lastHandoffOutcome == .importedAndSynced(importedCount: 1))
        #expect(vm.errorMessage == nil)
        #expect(await mock.syncCallCount == 1)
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
            SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, syncedFolders: 0)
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
    }

    @Test("pendingAutoFillPromptMessage reflects locked, unlocked, quarantined, and indeterminate states")
    func pendingAutoFillPromptMessages() async {
        let mock = Phase7SyncMockCore()
        let lockedAccount = MockFixtures.account(id: "acct-1", isUnlocked: false)
        let unlockedAccount = MockFixtures.account(id: "acct-1", isUnlocked: true)
        let sync = Self.makeViewModel(core: mock)

        #expect(sync.pendingAutoFillPromptMessage(phase: .locked(lockedAccount)) == nil)

        // Pending events while locked -> prompt to open & unlock.
        await mock.setPendingStatusResult(.success(PendingAutoFillHandoffStatus(pendingEventCount: 2)))
        _ = await sync.refreshPendingAutoFillHandoffs(accountID: lockedAccount.id, isAccountLocked: true)
        #expect(sync.pendingAutoFillSaveCount == 2)
        #expect(
            sync.pendingAutoFillPromptMessage(phase: .locked(lockedAccount), locale: Locale(identifier: "en"))
                == "Open and unlock to finish saving."
        )
        #expect(
            sync.pendingAutoFillPromptMessage(phase: .unlocked(unlockedAccount), locale: Locale(identifier: "en"))
                == "Saved by AutoFill on this device. Importing into your vault."
        )

        // Quarantined only -> needs attention.
        await mock.setPendingStatusResult(
            .success(PendingAutoFillHandoffStatus(pendingEventCount: 0, quarantinedEventCount: 1))
        )
        _ = await sync.refreshPendingAutoFillHandoffs(accountID: lockedAccount.id, isAccountLocked: true)
        #expect(
            sync.pendingAutoFillPromptMessage(phase: .locked(lockedAccount), locale: Locale(identifier: "en"))
                == "Staged AutoFill data needs attention."
        )

        // Indeterminate error -> unable to verify.
        await mock.setPendingStatusResult(.failure(VaultCoreError.storage("unavailable")))
        _ = await sync.refreshPendingAutoFillHandoffs(accountID: lockedAccount.id, isAccountLocked: true)
        #expect(sync.isAutoFillStatusIndeterminate == true)
        #expect(
            sync.pendingAutoFillPromptMessage(phase: .locked(lockedAccount), locale: Locale(identifier: "en"))
                == "Unable to verify staged AutoFill saves. Open and unlock to review."
        )
    }

    @Test("scheduleAutoSyncIfNeeded deduplicates per generation and drains before syncing")
    func autoSyncGenerationDeduplication() async throws {
        let mock = MockVaultCoreService()
        let unlockedAccount = AccountInfo(
            id: "acct-1",
            email: "host@example.test",
            serverURL: "https://vault.example.test",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false,
            lastSyncedAt: nil
        )
        await mock.setAccounts([unlockedAccount], activeID: unlockedAccount.id)
        await mock.setDrainedPasskeyCount(2)

        let session = AppSessionViewModel(core: mock)
        let sync = SyncStatusViewModel(core: mock)
        await session.start()
        defer { session.stop() }

        let generation = UUID()
        var completedCount = 0
        sync.scheduleAutoSyncIfNeeded(
            for: unlockedAccount,
            generation: generation,
            phaseProvider: { session.phase },
            drainBeforeSync: true,
            drainAfterSync: false
        ) { _ in
            completedCount += 1
        }
        // Duplicate call with same generation must be ignored.
        sync.scheduleAutoSyncIfNeeded(
            for: unlockedAccount,
            generation: generation,
            phaseProvider: { session.phase },
            drainBeforeSync: true,
            drainAfterSync: false
        ) { _ in
            completedCount += 1
        }

        try await Task.sleep(for: .milliseconds(60))
        #expect(completedCount == 1)
        #expect(sync.lastDrainedPasskeyCount == 2)
        #expect(sync.lastOutcome != nil)
    }

    @Test("AppLanguage.localeOverride maps system, English, and Simplified Chinese cleanly")
    func localeOverrides() {
        #expect(AppLanguage.system.localeOverride == nil)
        #expect(AppLanguage.english.localeOverride == Locale(identifier: "en"))
        #expect(AppLanguage.simplifiedChinese.localeOverride == Locale(identifier: "zh-Hans"))
    }
}

private actor CounterBox {
    private var value: Int = 0

    func increment() -> Int {
        value += 1
        return value
    }
}
