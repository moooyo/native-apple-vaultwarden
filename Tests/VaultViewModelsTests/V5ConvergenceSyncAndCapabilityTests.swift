import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

// MARK: - Narrow Capability Test Doubles (Zero VaultCoreServicing Boilerplate)

/// Minimal `SyncStatusViewModel` test double conforming ONLY to narrow sync/status capabilities.
private actor NarrowSyncStatusDouble:
    VaultSyncServicing,
    VaultEventServicing
{
    private var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

    var requiresFullRefreshByAccount: [String: Bool] = [:]
    var handoffStatusByAccount: [String: PendingAutoFillHandoffStatus] = [:]
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var drainHandler: (@Sendable (String) async throws -> Int)?

    private(set) var syncCalls: [(accountID: String, forceFullSync: Bool)] = []

    func setRequiresFullRefresh(_ required: Bool, for accountID: String) {
        requiresFullRefreshByAccount[accountID] = required
    }

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setDrainHandler(_ handler: (@Sendable (String) async throws -> Int)?) {
        drainHandler = handler
    }

    func emit(_ event: VaultSessionEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    // VaultEventServicing
    func events() async -> AsyncStream<VaultSessionEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.eventContinuations[id] = continuation
            continuation.onTermination = { _ in
                Task { await self.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    // VaultSyncServicing
    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCalls.append((accountID: accountID, forceFullSync: forceFullSync))
        if let syncHandler {
            return try await syncHandler(accountID, forceFullSync)
        }
        return SyncOutcome(skippedUnchanged: true)
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        if let drainHandler {
            return try await drainHandler(accountID)
        }
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        handoffStatusByAccount[accountID] ?? PendingAutoFillHandoffStatus()
    }

    func requiresFullRefresh(accountID: String) async throws -> Bool {
        requiresFullRefreshByAccount[accountID] ?? false
    }
}

/// Minimal `VaultListViewModel` test double conforming ONLY to `VaultListServicing`.
private actor NarrowVaultListDouble: VaultListServicing {
    var summaries: [CipherSummary] = []
    private(set) var archivedIDs: [String] = []

    func setSummaries(_ items: [CipherSummary]) {
        summaries = items
    }

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID, totalActiveCount: summaries.count)
    }

    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        _ = (accountID, request)
        return SummaryPageResponse(items: summaries, totalMatchedCount: summaries.count)
    }

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        _ = (accountID, cipherID)
        throw VaultCoreError.invalidInput("Not needed in narrow list test.")
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        CipherSummary(
            id: patch.cipherID,
            accountID: accountID,
            type: .login,
            name: patch.name ?? "Updated",
            favorite: patch.favorite ?? false,
            revisionDate: Date()
        )
    }

    func cloneCipher(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherSummary {
        _ = (accountID, cipherID, repromptPassword)
        throw VaultCoreError.invalidInput("Not needed in narrow list test.")
    }
    func trashCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func restoreCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func archiveCipher(accountID: String, cipherID: String) async throws {
        _ = accountID
        archivedIDs.append(cipherID)
        summaries.removeAll { $0.id == cipherID }
    }
    func unarchiveCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func emptyTrash(accountID: String) async throws -> Int { _ = accountID; return 0 }
    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: "f-1", accountID: accountID, name: name)
    }
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: folderID, accountID: accountID, name: name)
    }
    func deleteFolder(accountID: String, folderID: String) async throws { _ = (accountID, folderID) }
}

private actor NarrowCodesDouble: CodesServicing {
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        _ = request
        return SummaryPageResponse(items: [
            CipherSummary(id: "c1", accountID: accountID, type: .login, name: "GitHub", hasTOTP: true, revisionDate: Date())
        ])
    }

    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] {
        _ = (accountID, at)
        return [TOTPCodeSnapshot(cipherID: "c1", code: "654321", secondsRemaining: 20, period: 30)]
    }
}

private actor NarrowUnlockDouble: VaultUnlockServicing {
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        guard password == "correct" else { throw VaultCoreError.invalidCredentials }
        return AccountInfo(
            id: accountID,
            email: "user@example.com",
            serverURL: "https://vault.example.com",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
    }

    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        _ = (accountID, reason)
        throw VaultCoreError.biometricUnavailable
    }
}

private actor NarrowGeneratorHistoryDouble: GeneratorHistoryServicing {
    private var entries: [GeneratorHistoryItem] = []

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        _ = accountID
        return entries
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        _ = accountID
        entries.insert(GeneratorHistoryItem(value: value), at: 0)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        _ = accountID
        entries.removeAll()
    }
}

// MARK: - V5 Convergence D/G Tests

@MainActor
@Suite("V5Convergence — Separate Sync Outcomes & Narrow Capabilities (D/G)")
struct V5ConvergenceSyncAndCapabilityTests {

    @Test("Partial pull is never reported as upToDate, and missing watermark survives relaunch")
    func partialPullAndRelaunchRefreshRequired() async throws {
        let double = NarrowSyncStatusDouble()
        await double.setRequiresFullRefresh(true, for: "acct-1")

        // 1. Fresh relaunch: lastOutcome is nil, durable requiresFullRefresh is true.
        let relaunchedVM = SyncStatusViewModel(core: double)
        await relaunchedVM.loadStatus(accountID: "acct-1")

        #expect(relaunchedVM.lastOutcome == nil)
        #expect(relaunchedVM.statusReport.headline == .refreshRequired)
        #expect(relaunchedVM.hasPartialPull == true)
        #expect(relaunchedVM.statusReport.needsAttention == true)

        // 2. Partial pull during session (droppedMessages non-empty -> SyncOutcome.partialPull == true).
        await double.setSyncHandler { _, _ in
            SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 7,
                syncedFolders: 2,
                droppedMessages: ["ciphers:1"]
            )
        }
        let partialOutcome = try await relaunchedVM.sync(accountID: "acct-1", forceFullSync: false)
        #expect(partialOutcome.partialPull == true)
        #expect(relaunchedVM.statusReport.headline == .partialSync)
        #expect(relaunchedVM.statusReport.partialPullDropCount == 1)
        #expect(relaunchedVM.hasPartialPull == true)
        #expect(relaunchedVM.statusReport.needsAttention == true)

        // 3. Subsequent clean full sync clears requiresFullRefresh and reports upToDate.
        await double.setSyncHandler { accountID, _ in
            await double.setRequiresFullRefresh(false, for: accountID)
            return SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 8,
                syncedFolders: 2,
                droppedMessages: []
            )
        }
        _ = try await relaunchedVM.sync(accountID: "acct-1", forceFullSync: true)
        #expect(relaunchedVM.statusReport.headline == .upToDate)
        #expect(relaunchedVM.hasPartialPull == false)
        #expect(relaunchedVM.statusReport.needsAttention == false)
    }

    @Test("Second window updates on syncCompleted and account switch fences stale sync outcomes")
    func multiWindowObservationAndAccountSwitchFencing() async throws {
        let double = NarrowSyncStatusDouble()
        let vmWindowB = SyncStatusViewModel(core: double)
        let watcher = Task { await vmWindowB.observeSyncStatus(accountID: "acct-1") }
        defer { watcher.cancel() }

        // Allow subscription to attach.
        try await Task.sleep(for: .milliseconds(25))

        // Event for another account must be ignored.
        await double.emit(.syncCompleted(
            accountID: "acct-2",
            outcome: SyncOutcome(syncedCiphers: 99, droppedMessages: ["other:1"])
        ))
        try await Task.sleep(for: .milliseconds(25))
        #expect(vmWindowB.lastOutcome == nil)

        // Event for matching account updates second window truthfully.
        let outcome = SyncOutcome(syncedCiphers: 4, syncedFolders: 1, droppedMessages: ["ciphers:1"])
        await double.emit(.syncCompleted(accountID: "acct-1", outcome: outcome))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vmWindowB.lastOutcome == outcome)
        #expect(vmWindowB.hasPartialPull == true)

        // Account switch while a sync is in flight must fence stale completion.
        let gate = AsyncGate()
        await double.setSyncHandler { accountID, _ in
            if accountID == "acct-1" {
                await gate.enterAndWaitForRelease()
                return SyncOutcome(syncedCiphers: 50, droppedMessages: ["stale:1"])
            }
            return SyncOutcome(skippedUnchanged: true)
        }

        let vm = SyncStatusViewModel(core: double)
        let staleSync = Task { @MainActor in
            try await vm.sync(accountID: "acct-1")
        }
        await gate.waitUntilStarted()

        // Switch to acct-2 before acct-1 finishes.
        await vm.loadStatus(accountID: "acct-2")
        #expect(vm.lastOutcome == nil)

        await gate.release()
        _ = try await staleSync.value
        #expect(vm.lastOutcome == nil)
        #expect(vm.hasPartialPull == false)

        await double.emit(.locked(accountID: "acct-1"))
        await watcher.value
        #expect(vmWindowB.lastOutcome == nil)
    }

    @Test("Narrow capability ViewModels operate without VaultCoreServicing")
    func narrowCapabilityViewModelsWorkWithoutFullCore() async throws {
        // VaultListViewModel via VaultListServicing
        let listDouble = NarrowVaultListDouble()
        await listDouble.setSummaries([
            CipherSummary(id: "i1", accountID: "acct-1", type: .login, name: "Alpha", revisionDate: Date()),
            CipherSummary(id: "i2", accountID: "acct-1", type: .secureNote, name: "Beta", revisionDate: Date()),
        ])
        let listVM = VaultListViewModel(service: listDouble)
        await listVM.load(accountID: "acct-1")
        #expect(listVM.summaries.count == 2)
        try await listVM.archiveCipher(accountID: "acct-1", cipherID: "i1")
        #expect(await listDouble.archivedIDs == ["i1"])
        #expect(listVM.summaries.count == 1)

        // CodesViewModel via CodesServicing
        let codesVM = CodesViewModel(service: NarrowCodesDouble())
        await codesVM.load(accountID: "acct-1", at: Date(timeIntervalSince1970: 1_700_000_000))
        #expect(codesVM.entries.count == 1)
        #expect(codesVM.entries[0].snapshot.code == "654321")

        // UnlockViewModel via VaultUnlockServicing
        let lockedAccount = AccountInfo(
            id: "acct-1",
            email: "user@example.com",
            serverURL: "https://vault.example.com",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: false,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
        let unlockVM = UnlockViewModel(service: NarrowUnlockDouble(), account: lockedAccount)
        unlockVM.password = "correct"
        let unlocked = await unlockVM.unlockWithPassword()
        #expect(unlocked?.isUnlocked == true)

        // GeneratorViewModel via GeneratorHistoryServicing
        let genVM = GeneratorViewModel(historyService: NarrowGeneratorHistoryDouble())
        await genVM.recordSecret("s3cr3t!", accountID: "acct-1")
        #expect(genVM.history.count == 1)
    }

    @Test("Product-facing sync status strings are localized in both EN and zh-Hans")
    func enAndZhHansLocalizationCoverage() {
        let keys = [
            "Partial Sync",
            "Up to Date",
            "Key Changed",
            "Sync Status",
        ]

        let enLocale = Locale(identifier: "en")
        let zhLocale = Locale(identifier: "zh-Hans")
        for key in keys {
            let en = VaultSharedStrings.localized(key, locale: enLocale)
            let zh = VaultSharedStrings.localized(key, locale: zhLocale)
            #expect(!en.isEmpty, "Missing EN localization for \(key)")
            #expect(!zh.isEmpty, "Missing zh-Hans localization for \(key)")
            #expect(zh != en, "zh-Hans localization should differ from EN for \(key)")
        }
    }
}
