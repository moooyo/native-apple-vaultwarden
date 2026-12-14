import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

/// `VaultCoreServicing` + `SearchRecoveryServicing` test double that records interactive vs
/// standard overview/query calls so ViewModel fallback, polling, retry, and fencing are verified.
private actor SearchRecoveryMockCore: VaultCoreServicing, SearchRecoveryServicing {
    private let base = MockVaultCoreService()

    private(set) var standardOverviewCalls: [String] = []
    private(set) var standardQueryCalls: [(accountID: String, request: SummaryQueryRequest)] = []
    private(set) var interactiveOverviewCalls: [String] = []
    private(set) var interactiveSummaryCalls: [(accountID: String, request: SummaryQueryRequest)] = []
    private(set) var statusPollCalls: [String] = []
    private(set) var retryCalls: [String] = []

    var interactiveOverviewHandler: (@Sendable (String) async throws -> VaultOverview)?
    var interactiveSummariesHandler: (@Sendable (String, SummaryQueryRequest) async throws -> InteractiveSummaryPage)?
    var searchIndexStatusHandler: (@Sendable (String) async throws -> SearchIndexStatus)?
    var retrySearchIndexHandler: (@Sendable (String) async throws -> Void)?

    func setInteractiveOverviewHandler(_ handler: (@Sendable (String) async throws -> VaultOverview)?) {
        interactiveOverviewHandler = handler
    }

    func setInteractiveSummariesHandler(
        _ handler: (@Sendable (String, SummaryQueryRequest) async throws -> InteractiveSummaryPage)?
    ) {
        interactiveSummariesHandler = handler
    }

    func setSearchIndexStatusHandler(_ handler: (@Sendable (String) async throws -> SearchIndexStatus)?) {
        searchIndexStatusHandler = handler
    }

    func setRetrySearchIndexHandler(_ handler: (@Sendable (String) async throws -> Void)?) {
        retrySearchIndexHandler = handler
    }

    // MARK: - SearchRecoveryServicing

    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        interactiveOverviewCalls.append(accountID)
        if let interactiveOverviewHandler {
            return try await interactiveOverviewHandler(accountID)
        }
        return try await base.vaultOverview(accountID: accountID)
    }

    func interactiveSummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> InteractiveSummaryPage {
        interactiveSummaryCalls.append((accountID, request))
        if let interactiveSummariesHandler {
            return try await interactiveSummariesHandler(accountID, request)
        }
        let page = try await base.querySummaries(accountID: accountID, request: request)
        return InteractiveSummaryPage(page: page, status: .ready)
    }

    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        statusPollCalls.append(accountID)
        if let searchIndexStatusHandler {
            return try await searchIndexStatusHandler(accountID)
        }
        return .ready
    }

    func retrySearchIndex(accountID: String) async throws {
        retryCalls.append(accountID)
        if let retrySearchIndexHandler {
            try await retrySearchIndexHandler(accountID)
        }
    }

    // MARK: - Forwarded VaultCoreServicing

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome { try await base.sync(accountID: accountID, forceFullSync: forceFullSync) }
    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] { try await base.pendingChanges(accountID: accountID) }
    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws { try await base.resolveOutboxIssue(accountID: accountID, outboxID: outboxID, action: action) }
    func drainPasskeyHandoffs(accountID: String) async throws -> Int { try await base.drainPasskeyHandoffs(accountID: accountID) }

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
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo { try await base.unlockWithMasterPassword(accountID: accountID, password: password) }
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo { try await base.unlockWithBiometrics(accountID: accountID, reason: reason) }
    func enableBiometricUnlock(accountID: String) async throws { try await base.enableBiometricUnlock(accountID: accountID) }
    func disableBiometricUnlock(accountID: String) async throws { try await base.disableBiometricUnlock(accountID: accountID) }
    func lock(accountID: String) async -> LockResult { await base.lock(accountID: accountID) }
    func lockAll() async -> LockResult { await base.lockAll() }
    func signOut(accountID: String) async throws { try await base.signOut(accountID: accountID) }
    func vaultOverview(accountID: String) async throws -> VaultOverview {
        standardOverviewCalls.append(accountID)
        return try await base.vaultOverview(accountID: accountID)
    }
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        standardQueryCalls.append((accountID, request))
        return try await base.querySummaries(accountID: accountID, request: request)
    }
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
        try await base.uploadAttachment(accountID: accountID, cipherID: cipherID, fileURL: fileURL, fileName: fileName, repromptPassword: repromptPassword)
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

private actor RecoverySequenceBox {
    var status: SearchIndexStatus
    var queuedStatuses: [SearchIndexStatus]
    var overviewVersion: Int = 0

    init(initial: SearchIndexStatus, queued: [SearchIndexStatus] = []) {
        self.status = initial
        self.queuedStatuses = queued
    }

    func nextPolledStatus() -> SearchIndexStatus {
        if !queuedStatuses.isEmpty {
            status = queuedStatuses.removeFirst()
        }
        return status
    }

    func setStatus(_ next: SearchIndexStatus, queued: [SearchIndexStatus] = []) {
        status = next
        queuedStatuses = queued
    }

    func currentStatus() -> SearchIndexStatus {
        status
    }

    func nextOverviewVersion() -> Int {
        overviewVersion += 1
        return overviewVersion
    }
}

private func makeOverview(
    accountID: String,
    totalActive: Int,
    folders: [FolderSummary] = []
) -> VaultOverview {
    VaultOverview(
        accountID: accountID,
        totalActiveCount: totalActive,
        unfiledCount: totalActive,
        typeCounts: [.login: totalActive],
        folders: folders
    )
}

@MainActor
@Suite("v5 Search Recovery Degraded Browsing ViewModel Tests")
struct SearchRecoveryViewModelTests {
    @Test("Prefers interactive APIs, preserves temporary newest-first fallback, and auto-reloads when ready", .timeLimit(.minutes(1)))
    func rebuildingFallbackAndAutoReloadOnReady() async {
        let mock = SearchRecoveryMockCore()
        let newestZebra = MockFixtures.summary(
            id: "c-newest",
            type: .login,
            name: "Zebra Portal",
            revisionDate: Date(timeIntervalSince1970: 500)
        )
        let olderAlpha = MockFixtures.summary(
            id: "c-older",
            type: .login,
            name: "Alpha Account",
            revisionDate: Date(timeIntervalSince1970: 100)
        )

        let state = RecoverySequenceBox(
            initial: .rebuilding(completed: 1, total: 4),
            queued: [.rebuilding(completed: 3, total: 4), .ready]
        )

        await mock.setInteractiveOverviewHandler { accountID in
            let status = await state.currentStatus()
            return makeOverview(accountID: accountID, totalActive: status == .ready ? 2 : 1)
        }
        await mock.setInteractiveSummariesHandler { _, _ in
            let status = await state.currentStatus()
            let items = status == .ready ? [olderAlpha, newestZebra] : [newestZebra, olderAlpha]
            return InteractiveSummaryPage(
                page: SummaryPageResponse(items: items, totalMatchedCount: items.count),
                status: status
            )
        }
        await mock.setSearchIndexStatusHandler { _ in
            await state.nextPolledStatus()
        }

        let vm = VaultListViewModel(
            core: mock,
            searchIndexPollInterval: .milliseconds(10),
            maxSearchIndexPollAttempts: 20
        )
        vm.sortOrder = .name
        await vm.load(accountID: "acct-1")

        // Uses interactive APIs exclusively when core conforms.
        #expect(await mock.standardOverviewCalls.isEmpty)
        #expect(await mock.standardQueryCalls.isEmpty)
        #expect(await mock.interactiveOverviewCalls == ["acct-1"])
        #expect(vm.searchIndexStatus == .rebuilding(completed: 1, total: 4))
        #expect(vm.isUsingTemporarySortOrder == true)
        #expect(vm.isSearchDeferred == false)
        // Temporary newest-first order is preserved even while user sortOrder == .name.
        #expect(vm.summaries.map(\.id) == ["c-newest", "c-older"])
        #expect(vm.totalActiveCount == 1)

        // Wait for bounded polling to observe `.ready` and auto-reload overview + sorted list.
        for _ in 0..<50 where vm.searchIndexStatus != .ready || vm.summaries.map(\.id) != ["c-older", "c-newest"] {
            try? await Task.sleep(for: .milliseconds(10))
        }

        #expect(vm.searchIndexStatus == .ready)
        #expect(vm.isUsingTemporarySortOrder == false)
        #expect(vm.summaries.map(\.id) == ["c-older", "c-newest"])
        #expect(vm.totalActiveCount == 2)
        #expect(await mock.interactiveOverviewCalls.count == 2)

        // Polling stops once ready (no busy polling).
        let pollsAtReady = await mock.statusPollCalls.count
        try? await Task.sleep(for: .milliseconds(40))
        #expect(await mock.statusPollCalls.count == pollsAtReady)
    }

    @Test("Distinguishes deferred nonempty search from zero-match search, offers clear to browse, and auto-reloads active query when ready", .timeLimit(.minutes(1)))
    func deferredSearchVsEmptySearchAndAutoReload() async {
        let mock = SearchRecoveryMockCore()
        let github = MockFixtures.summary(id: "c-gh", type: .login, name: "GitHub", revisionDate: Date(timeIntervalSince1970: 300))
        let bank = MockFixtures.summary(id: "c-bank", type: .login, name: "Bank", revisionDate: Date(timeIntervalSince1970: 100))

        let state = RecoverySequenceBox(initial: .rebuilding(completed: 0, total: 0))

        await mock.setInteractiveOverviewHandler { accountID in
            makeOverview(accountID: accountID, totalActive: 2)
        }
        await mock.setInteractiveSummariesHandler { _, request in
            let status = await state.currentStatus()
            let trimmed = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if status != .ready {
                if !trimmed.isEmpty {
                    return InteractiveSummaryPage(
                        page: SummaryPageResponse(items: [], totalMatchedCount: 0, isSearchResult: true),
                        status: status
                    )
                }
                return InteractiveSummaryPage(
                    page: SummaryPageResponse(items: [github, bank], totalMatchedCount: 2),
                    status: status
                )
            }
            if !trimmed.isEmpty {
                let matched = [github, bank].filter { $0.name.localizedCaseInsensitiveContains(trimmed) }
                return InteractiveSummaryPage(
                    page: SummaryPageResponse(items: matched, totalMatchedCount: matched.count, isSearchResult: true),
                    status: .ready
                )
            }
            return InteractiveSummaryPage(
                page: SummaryPageResponse(items: [bank, github], totalMatchedCount: 2),
                status: .ready
            )
        }
        await mock.setSearchIndexStatusHandler { _ in
            await state.nextPolledStatus()
        }

        let vm = VaultListViewModel(
            core: mock,
            searchIndexPollInterval: .milliseconds(10),
            maxSearchIndexPollAttempts: 40
        )
        await vm.load(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c-gh", "c-bank"])

        // Nonblank search while rebuilding is deferred (never shows unfiltered browse items).
        vm.searchQuery = "github"
        await vm.search(accountID: "acct-1")
        #expect(vm.isSearchDeferred == true)
        #expect(vm.summaries.isEmpty)
        #expect(vm.totalMatchedCount == 0)

        // Clearing search returns to degraded browse immediately.
        await vm.clearSearchAndBrowse(accountID: "acct-1")
        #expect(vm.searchQuery.isEmpty)
        #expect(vm.isSearchDeferred == false)
        #expect(vm.summaries.map(\.id) == ["c-gh", "c-bank"])

        // Re-enter search while still rebuilding, then let index become ready -> auto-reloads active query.
        vm.searchQuery = "github"
        await vm.search(accountID: "acct-1")
        #expect(vm.isSearchDeferred == true)
        #expect(vm.summaries.isEmpty)

        await state.setStatus(.ready)
        for _ in 0..<50 where vm.isSearchDeferred || vm.summaries.map(\.id) != ["c-gh"] {
            try? await Task.sleep(for: .milliseconds(10))
        }
        #expect(vm.searchIndexStatus == .ready)
        #expect(vm.isSearchDeferred == false)
        #expect(vm.summaries.map(\.id) == ["c-gh"])
        #expect(vm.totalMatchedCount == 1)

        // Real zero-match search when ready is NOT deferred.
        vm.searchQuery = "nonexistent-term"
        await vm.search(accountID: "acct-1")
        #expect(vm.searchIndexStatus == .ready)
        #expect(vm.isSearchDeferred == false)
        #expect(vm.summaries.isEmpty)
        #expect(vm.totalMatchedCount == 0)
    }

    @Test("Unavailable status does not poll until retry, then rebuilds and auto-reloads; polling is strictly bounded", .timeLimit(.minutes(1)))
    func unavailableRetryAndBoundedPolling() async {
        let mock = SearchRecoveryMockCore()
        let item = MockFixtures.summary(id: "c-1", type: .login, name: "Alpha")
        let state = RecoverySequenceBox(initial: .unavailable)

        await mock.setInteractiveOverviewHandler { accountID in
            makeOverview(accountID: accountID, totalActive: 1)
        }
        await mock.setInteractiveSummariesHandler { _, request in
            let status = await state.currentStatus()
            let hasQuery = !(request.searchQuery?.isEmpty ?? true)
            if status != .ready && hasQuery {
                return InteractiveSummaryPage(
                    page: SummaryPageResponse(items: [], totalMatchedCount: 0, isSearchResult: true),
                    status: status
                )
            }
            return InteractiveSummaryPage(
                page: SummaryPageResponse(items: [item], totalMatchedCount: 1, isSearchResult: hasQuery),
                status: status
            )
        }
        await mock.setSearchIndexStatusHandler { _ in
            await state.nextPolledStatus()
        }
        await mock.setRetrySearchIndexHandler { _ in
            await state.setStatus(.rebuilding(completed: 1, total: 2), queued: [.ready])
        }

        let vm = VaultListViewModel(
            core: mock,
            searchIndexPollInterval: .milliseconds(10),
            maxSearchIndexPollAttempts: 20
        )
        vm.searchQuery = "alpha"
        await vm.load(accountID: "acct-1")

        #expect(vm.searchIndexStatus == .unavailable)
        #expect(vm.isSearchDeferred == true)
        #expect(vm.summaries.isEmpty)

        // Unavailable state must NOT poll in the background.
        try? await Task.sleep(for: .milliseconds(35))
        #expect(await mock.statusPollCalls.isEmpty)

        // Retry triggers rebuild, bounded poll observes `.ready`, and active query auto-loads.
        await vm.retrySearchIndex(accountID: "acct-1")
        #expect(await mock.retryCalls == ["acct-1"])

        for _ in 0..<50 where vm.searchIndexStatus != .ready || vm.summaries.map(\.id) != ["c-1"] {
            try? await Task.sleep(for: .milliseconds(10))
        }
        #expect(vm.searchIndexStatus == .ready)
        #expect(vm.isSearchDeferred == false)
        #expect(vm.summaries.map(\.id) == ["c-1"])

        // Bounded polling stops after `maxSearchIndexPollAttempts` when stuck in `.rebuilding`.
        let stuckMock = SearchRecoveryMockCore()
        await stuckMock.setInteractiveOverviewHandler { accountID in
            makeOverview(accountID: accountID, totalActive: 1)
        }
        await stuckMock.setInteractiveSummariesHandler { _, _ in
            InteractiveSummaryPage(
                page: SummaryPageResponse(items: [item], totalMatchedCount: 1),
                status: .rebuilding(completed: 0, total: 10)
            )
        }
        await stuckMock.setSearchIndexStatusHandler { _ in
            .rebuilding(completed: 1, total: 10)
        }

        // Bounded polling stops after `maxSearchIndexPollAttempts` and transitions to `.unavailable`
        // so the user is offered Retry instead of hanging forever on a frozen rebuilding banner.
        let boundedVM = VaultListViewModel(
            core: stuckMock,
            searchIndexPollInterval: .milliseconds(5),
            maxSearchIndexPollAttempts: 3
        )
        await boundedVM.load(accountID: "acct-1")
        try? await Task.sleep(for: .milliseconds(80))
        #expect(await stuckMock.statusPollCalls.count == 3)
        #expect(boundedVM.searchIndexStatus == .unavailable)
    }

    @Test("Clears stale results and counts on load failure, search failure, account switch, and lock during rebuild polling", .timeLimit(.minutes(1)))
    func noStaleResultsOrCountsOnFailureAccountSwitchAndLock() async {
        let mock = SearchRecoveryMockCore()
        let acct1Item = MockFixtures.summary(id: "a1-item", type: .login, name: "Account One")
        let acct1Folder = FolderSummary(id: "f-a1", accountID: "acct-1", name: "Personal", itemCount: 1)

        await mock.setInteractiveOverviewHandler { accountID in
            if accountID == "acct-2" {
                throw VaultCoreError.storage("Account 2 unavailable")
            }
            return makeOverview(accountID: accountID, totalActive: 1, folders: [acct1Folder])
        }
        await mock.setInteractiveSummariesHandler { accountID, request in
            if request.searchQuery == "boom" {
                throw VaultCoreError.storage("Query failed")
            }
            return InteractiveSummaryPage(
                page: SummaryPageResponse(items: [acct1Item], totalMatchedCount: 1),
                status: .ready
            )
        }

        let vm = VaultListViewModel(core: mock, searchIndexPollInterval: .milliseconds(10))
        await vm.load(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["a1-item"])
        #expect(vm.totalMatchedCount == 1)
        #expect(vm.totalActiveCount == 1)
        #expect(vm.folders.count == 1)

        // Search failure must clear stale browse items and matched count.
        vm.searchQuery = "boom"
        await vm.search(accountID: "acct-1")
        #expect(vm.summaries.isEmpty)
        #expect(vm.totalMatchedCount == 0)
        #expect(vm.errorMessage != nil)

        // Reload Account 1 cleanly, then switch to Account 2 whose load fails -> zero Account 1 bleed.
        vm.searchQuery = ""
        await vm.load(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["a1-item"])
        #expect(vm.totalActiveCount == 1)

        await vm.load(accountID: "acct-2")
        #expect(vm.summaries.isEmpty)
        #expect(vm.totalMatchedCount == 0)
        #expect(vm.totalActiveCount == 0)
        #expect(vm.folders.isEmpty)
        #expect(vm.errorMessage != nil)

        // Lock (`clear()`) during an in-flight rebuild status poll fences late `.ready` auto-reload.
        let lockMock = SearchRecoveryMockCore()
        let pollGate = AsyncGate()
        await lockMock.setInteractiveOverviewHandler { accountID in
            makeOverview(accountID: accountID, totalActive: 1)
        }
        await lockMock.setInteractiveSummariesHandler { _, _ in
            InteractiveSummaryPage(
                page: SummaryPageResponse(items: [acct1Item], totalMatchedCount: 1),
                status: .rebuilding(completed: 1, total: 5)
            )
        }
        await lockMock.setSearchIndexStatusHandler { _ in
            await pollGate.enterAndWaitForRelease()
            return .ready
        }

        let lockedVM = VaultListViewModel(
            core: lockMock,
            searchIndexPollInterval: .milliseconds(5),
            maxSearchIndexPollAttempts: 10
        )
        await lockedVM.load(accountID: "acct-1")
        await pollGate.waitUntilStarted()

        // Simulate lock while poll is suspended.
        lockedVM.clear()
        await pollGate.release()
        try? await Task.sleep(for: .milliseconds(30))

        #expect(lockedVM.summaries.isEmpty)
        #expect(lockedVM.totalMatchedCount == 0)
        #expect(lockedVM.totalActiveCount == 0)
        #expect(lockedVM.searchIndexStatus == .ready)
        #expect(await lockMock.interactiveOverviewCalls.count == 1)
    }

    @Test("Preserves pagination restart and filters while degraded, and preserves legacy path for non-conforming cores", .timeLimit(.minutes(1)))
    func degradedPaginationRestartFiltersAndLegacyCoreFallback() async {
        let mock = SearchRecoveryMockCore()
        let p1Newest = MockFixtures.summary(id: "c-3", type: .login, name: "Zebra", revisionDate: Date(timeIntervalSince1970: 300))
        let p1Middle = MockFixtures.summary(id: "c-2", type: .card, name: "Middle", revisionDate: Date(timeIntervalSince1970: 200))
        let restarted = MockFixtures.summary(id: "c-4", type: .login, name: "Brand New", revisionDate: Date(timeIntervalSince1970: 400))

        await mock.setInteractiveOverviewHandler { accountID in
            makeOverview(accountID: accountID, totalActive: 3)
        }
        await mock.setInteractiveSummariesHandler { _, request in
            if request.cursor == nil {
                return InteractiveSummaryPage(
                    page: SummaryPageResponse(
                        items: [p1Newest, p1Middle],
                        nextCursor: .searchOffset(2),
                        totalMatchedCount: 3
                    ),
                    status: .rebuilding(completed: 2, total: 6)
                )
            }
            return InteractiveSummaryPage(
                page: SummaryPageResponse(
                    items: [restarted, p1Newest],
                    nextCursor: nil,
                    totalMatchedCount: 2,
                    didRestartPagination: true
                ),
                status: .rebuilding(completed: 4, total: 6)
            )
        }
        await mock.setSearchIndexStatusHandler { _ in
            .rebuilding(completed: 4, total: 6)
        }

        let vm = VaultListViewModel(
            core: mock,
            searchIndexPollInterval: .seconds(60),
            maxSearchIndexPollAttempts: 1
        )
        vm.pageSize = 2
        await vm.load(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c-3", "c-2"])
        #expect(vm.hasMorePages == true)

        // Next page signals `didRestartPagination: true` -> replaces prior rows cleanly in newest-first order.
        await vm.loadNextPageIfNeeded(accountID: "acct-1", currentItemID: "c-2")
        #expect(vm.summaries.map(\.id) == ["c-4", "c-3"])
        #expect(vm.hasMorePages == false)
        #expect(vm.totalMatchedCount == 2)

        // Client-side filter narrows degraded results without losing newest-first fallback order.
        vm.typeFilter = .login
        #expect(vm.summaries.map(\.id) == ["c-4", "c-3"])
        vm.clear()

        // Non-conforming service continues to use standard `vaultOverview` + `querySummaries`.
        let legacyCore = MockVaultCoreService()
        await legacyCore.setSnapshot(
            VaultSnapshot(
                accountID: "acct-legacy",
                summaries: [p1Newest, p1Middle],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            ),
            for: .active
        )
        let legacyVM = VaultListViewModel(core: legacyCore)
        legacyVM.sortOrder = .name
        await legacyVM.load(accountID: "acct-legacy")
        #expect(legacyVM.searchIndexStatus == .ready)
        #expect(legacyVM.isSearchDeferred == false)
        #expect(legacyVM.summaries.map(\.id) == ["c-2", "c-3"])
    }

    @Test("Filter-triggered reload runs uncancelled and lock during ready-transition overview refresh clears stale rows", .timeLimit(.minutes(1)))
    func filterReloadNotSelfCancelledAndOverviewLockClearsStaleRows() async {
        let mock = SearchRecoveryMockCore()
        let login = MockFixtures.summary(id: "c-login", type: .login, name: "Login", revisionDate: Date(timeIntervalSince1970: 200))
        let card = MockFixtures.summary(id: "c-card", type: .card, name: "Card", revisionDate: Date(timeIntervalSince1970: 100))

        let overviewShouldLock = RecoverySequenceBox(initial: .rebuilding(completed: 1, total: 2))
        await mock.setInteractiveOverviewHandler { accountID in
            try Task.checkCancellation()
            if await overviewShouldLock.currentStatus() == .ready {
                throw VaultCoreError.locked
            }
            return makeOverview(accountID: accountID, totalActive: 2)
        }
        await mock.setInteractiveSummariesHandler { _, request in
            try Task.checkCancellation()
            let status = await overviewShouldLock.currentStatus()
            let items: [CipherSummary] = request.typeFilter == .card ? [card] : [login, card]
            return InteractiveSummaryPage(
                page: SummaryPageResponse(
                    items: items,
                    nextCursor: request.typeFilter == nil ? .searchOffset(2) : nil,
                    totalMatchedCount: items.count
                ),
                status: status
            )
        }

        let vm = VaultListViewModel(
            core: mock,
            searchIndexPollInterval: .seconds(60),
            maxSearchIndexPollAttempts: 1
        )
        await vm.load(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c-login", "c-card"])

        // Mutating a filter while paginated triggers `activeFilterReloadTask` -> must NOT self-cancel.
        vm.typeFilter = .card
        for _ in 0..<40 where await mock.interactiveSummaryCalls.count < 2 {
            try? await Task.sleep(for: .milliseconds(10))
        }
        #expect(await mock.interactiveSummaryCalls.count == 2)
        #expect(vm.summaries.map(\.id) == ["c-card"])
        #expect(vm.errorMessage == nil)

        // When `.rebuilding -> .ready` triggers an overview refresh that fails with `.locked`,
        // stale rows and counts must be cleared instead of silently restored.
        await overviewShouldLock.setStatus(.ready)
        await vm.reloadQuery(accountID: "acct-1")
        #expect(vm.summaries.isEmpty)
        #expect(vm.totalMatchedCount == 0)
        #expect(vm.totalActiveCount == 0)
        #expect(vm.errorMessage != nil)
    }
}
