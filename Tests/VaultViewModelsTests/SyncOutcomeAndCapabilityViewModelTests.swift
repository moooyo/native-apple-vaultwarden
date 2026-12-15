import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

/// Minimal `SyncStatusViewModel` test double conforming only to `VaultSyncServicing`.
private actor NarrowSyncStatusDouble: VaultSyncServicing {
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

@MainActor
@Suite("V5Convergence — Separate Sync Outcomes & Domain Capabilities")
struct V5ConvergenceSyncAndCapabilityTests {
    @Test("Partial pull is never reported as upToDate, and missing watermark survives relaunch")
    func partialPullAndRelaunchRefreshRequired() async throws {
        let double = NarrowSyncStatusDouble()
        await double.setRequiresFullRefresh(true, for: "acct-1")

        let relaunchedVM = SyncStatusViewModel(core: double)
        await relaunchedVM.loadStatus(accountID: "acct-1")

        #expect(relaunchedVM.lastOutcome == nil)
        #expect(relaunchedVM.statusReport.headline == .refreshRequired)
        #expect(relaunchedVM.hasPartialPull == true)
        #expect(relaunchedVM.statusReport.needsAttention == true)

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
        let dispatcher = VaultEventDispatcher(eventStream: { await double.events() })
        await dispatcher.start()
        defer { dispatcher.stop() }
        let vmWindowB = SyncStatusViewModel(core: double, dispatcher: dispatcher)
        vmWindowB.observe(accountID: "acct-1")
        await vmWindowB.loadStatus(accountID: "acct-1")

        await double.emit(.syncCompleted(
            accountID: "acct-2",
            outcome: SyncOutcome(syncedCiphers: 99, droppedMessages: ["other:1"])
        ))
        try await Task.sleep(for: .milliseconds(25))
        #expect(vmWindowB.lastOutcome == nil)

        let outcome = SyncOutcome(syncedCiphers: 4, syncedFolders: 1, droppedMessages: ["ciphers:1"])
        await double.emit(.syncCompleted(accountID: "acct-1", outcome: outcome))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vmWindowB.lastOutcome == outcome)
        #expect(vmWindowB.hasPartialPull == true)

        let gate = AsyncGate()
        await double.setSyncHandler { accountID, _ in
            if accountID == "acct-1" {
                await gate.enterAndWaitForRelease()
                return SyncOutcome(syncedCiphers: 50, droppedMessages: ["stale:1"])
            }
            return SyncOutcome(skippedUnchanged: true)
        }

        let vm = SyncStatusViewModel(core: double, dispatcher: dispatcher)
        let staleSync = Task { @MainActor in
            try await vm.sync(accountID: "acct-1")
        }
        await gate.waitUntilStarted()

        await vm.loadStatus(accountID: "acct-2")
        #expect(vm.lastOutcome == nil)

        await gate.release()
        _ = try await staleSync.value
        #expect(vm.lastOutcome == nil)
        #expect(vm.hasPartialPull == false)

        await double.emit(.locked(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vmWindowB.lastOutcome == nil)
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
        }
    }
}
